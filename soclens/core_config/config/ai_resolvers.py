"""AI / LLM provider, model, and Microsoft Copilot preset resolvers."""

from __future__ import annotations

import json
import math
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from soclens.core_config.config.http_transport import (
    get_rf_verify_ssl,
    is_global_insecure_ssl,
    parse_ssl_verify,
)
from soclens.core_config.config.models import (
    COPILOT_LLM_PROVIDERS,
    DEFAULT_COPILOT_DIRECTLINE_URL,
    DEFAULT_GEMINI_BASE_URL,
    DEFAULT_GEMINI_MODEL,
    DEFAULT_M365_COPILOT_GRAPH_URL,
    DEFAULT_MS_AUTHORITY_HOST,
    DEFAULT_OLLAMA_BASE_URL,
    DEFAULT_OPENAI_BASE_URL,
    SUPPORTED_LLM_PROVIDERS,
    ConfigurationError,
    CopilotAgentPreset,
    LocalLLMConfig,
    _clean_optional_str,
    _eff_setting,
    build_copilot_d2e_url,
    is_copilot_d2e_url,
    normalize_llm_model_name,
)
from soclens.core_config.settings import MS_COPILOT_AUTH_MODES


def _normalize_llm_provider(raw_provider: str | None) -> str:
    cleaned = (_clean_optional_str(raw_provider) or "ollama").lower()
    aliases = {
        "openai-compatible": "openai",
        "openai_compatible": "openai",
        "google": "gemini",
        "google_gemini": "gemini",
        "google-gemini": "gemini",
        "gemini-api": "gemini",
        "gemini_api": "gemini",
        "copilot": "m365_copilot",
        "m365": "m365_copilot",
        "m365-copilot": "m365_copilot",
        "enterprise_copilot": "m365_copilot",
        "directline": "copilot_directline",
        "copilot-directline": "copilot_directline",
        "copilot_studio": "copilot_studio",
        "copilot-studio": "copilot_studio",
        "d2e": "copilot_studio",
        "security-copilot": "security_copilot",
        "sec_copilot": "security_copilot",
        "secops": "security_copilot",
    }
    cleaned = aliases.get(cleaned, cleaned)
    if cleaned not in SUPPORTED_LLM_PROVIDERS:
        try:
            from soclens.ai_providers.registry import DEFAULT_AI_PROVIDER_REGISTRY

            plugin_id = DEFAULT_AI_PROVIDER_REGISTRY.resolve_id(cleaned)
        except Exception:
            plugin_id = None
        if plugin_id:
            return plugin_id
        raise ConfigurationError(
            f"Unsupported LLM provider '{raw_provider}'. "
            f"Expected one of: {', '.join(sorted(SUPPORTED_LLM_PROVIDERS))}."
        )
    return cleaned


def parse_copilot_agent_presets(raw: str | Sequence[Mapping[str, Any]] | None) -> tuple[CopilotAgentPreset, ...]:
    """Parse ``ms_copilot_agents_json`` into validated ``CopilotAgentPreset`` entries."""
    if raw is None:
        return ()
    data: Any
    if isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned:
            return ()
        try:
            data = json.loads(cleaned)
        except ValueError as exc:
            raise ConfigurationError(
                f"Invalid JSON in ms_copilot_agents_json: {exc}"
            ) from exc
    else:
        data = raw

    items: list[Mapping[str, Any]] = []
    if isinstance(data, dict):
        # Allow {"Agent Name": "https://token-endpoint..." or {config dict}}
        for name, val in data.items():
            clean_name = str(name).strip()
            if not clean_name:
                continue
            if isinstance(val, str):
                items.append(
                    {
                        "name": clean_name,
                        "provider": "copilot_directline",
                        "token_endpoint": val.strip(),
                    }
                )
            elif isinstance(val, Mapping):
                entry = dict(val)
                entry.setdefault("name", clean_name)
                items.append(entry)
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, Mapping):
                items.append(item)
    else:
        raise ConfigurationError(
            "ms_copilot_agents_json must be a JSON array of agent objects or a JSON object map."
        )

    presets: list[CopilotAgentPreset] = []
    seen: set[str] = set()
    for item in items:
        name = _clean_optional_str(str(item.get("name") or ""))
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        prov = _normalize_llm_provider(
            _clean_optional_str(str(item.get("provider") or "")) or "m365_copilot"
        )
        raw_wg = item.get("web_grounding")
        web_grounding: bool | None = None
        if isinstance(raw_wg, bool):
            web_grounding = raw_wg
        elif isinstance(raw_wg, str) and raw_wg.strip():
            web_grounding = raw_wg.strip().lower() in ("1", "true", "yes", "on")
        presets.append(
            CopilotAgentPreset(
                name=name,
                provider=prov,
                model=_clean_optional_str(
                    str(item["model"]) if item.get("model") is not None else None
                ),
                base_url=_clean_optional_str(
                    str(item["base_url"]) if item.get("base_url") is not None else None
                ),
                token_endpoint=_clean_optional_str(
                    str(item["token_endpoint"]) if item.get("token_endpoint") is not None else None
                ),
                directline_secret=_clean_optional_str(
                    str(item["directline_secret"])
                    if item.get("directline_secret") is not None
                    else None
                ),
                bearer_token=_clean_optional_str(
                    str(item["bearer_token"]) if item.get("bearer_token") is not None else None
                ),
                workspace=_clean_optional_str(
                    str(item["workspace"]) if item.get("workspace") is not None else None
                ),
                web_grounding=web_grounding,
                auth_mode=_clean_optional_str(
                    str(item["auth_mode"]) if item.get("auth_mode") is not None else None
                ),
                tenant_id=_clean_optional_str(
                    str(item["tenant_id"]) if item.get("tenant_id") is not None else None
                ),
                client_id=_clean_optional_str(
                    str(item["client_id"]) if item.get("client_id") is not None else None
                ),
                client_secret=_clean_optional_str(
                    str(item["client_secret"]) if item.get("client_secret") is not None else None
                ),
                client_cert_path=_clean_optional_str(
                    str(item["client_cert_path"]) if item.get("client_cert_path") is not None else None
                ),
                account=_clean_optional_str(
                    str(item["account"]) if item.get("account") is not None else None
                ),
                oauth_scope=_clean_optional_str(
                    str(item["oauth_scope"]) if item.get("oauth_scope") is not None else None
                ),
                authority_host=_clean_optional_str(
                    str(item["authority_host"]) if item.get("authority_host") is not None else None
                ),
                d2e_url=_clean_optional_str(
                    str(item["d2e_url"]) if item.get("d2e_url") is not None else None
                ),
                environment_id=_clean_optional_str(
                    str(item["environment_id"]) if item.get("environment_id") is not None else None
                ),
                agent_schema=_clean_optional_str(
                    str(item["agent_schema"]) if item.get("agent_schema") is not None else None
                ),
                directline_user_id=_clean_optional_str(
                    str(item["directline_user_id"])
                    if item.get("directline_user_id") is not None
                    else None
                ),
            )
        )
    return tuple(presets)


def _parse_positive_float(raw_value: float | str | None, *, default: float, name: str) -> float:
    if raw_value is None:
        return default
    if isinstance(raw_value, bool):
        raise ConfigurationError(f"Invalid {name}: {raw_value!r}")
    if isinstance(raw_value, str):
        cleaned = raw_value.strip()
        if not cleaned:
            return default
        try:
            parsed = float(cleaned)
        except ValueError as exc:
            raise ConfigurationError(f"Invalid {name}: {raw_value!r}") from exc
    else:
        parsed = float(raw_value)
    if not math.isfinite(parsed) or parsed <= 0:
        raise ConfigurationError(f"{name} must be a positive finite number, got {raw_value!r}")
    return parsed


def _parse_temperature(raw_value: float | str | None, *, default: float = 0.2) -> float:
    if raw_value is None:
        return default
    if isinstance(raw_value, bool):
        raise ConfigurationError(f"Invalid temperature: {raw_value!r}")
    if isinstance(raw_value, str):
        cleaned = raw_value.strip()
        if not cleaned:
            return default
        try:
            parsed = float(cleaned)
        except ValueError as exc:
            raise ConfigurationError(f"Invalid temperature: {raw_value!r}") from exc
    else:
        parsed = float(raw_value)
    if not math.isfinite(parsed) or parsed < 0.0 or parsed > 2.0:
        raise ConfigurationError(
            f"temperature must be between 0.0 and 2.0, got {raw_value!r}"
        )
    return parsed


def _parse_optional_positive_int(raw_value: int | str | None, *, name: str) -> int | None:
    if raw_value is None:
        return None
    if isinstance(raw_value, bool):
        raise ConfigurationError(f"Invalid {name}: {raw_value!r}")
    if isinstance(raw_value, str):
        cleaned = raw_value.strip()
        if not cleaned:
            return None
        try:
            parsed = int(cleaned)
        except ValueError as exc:
            raise ConfigurationError(f"Invalid {name}: {raw_value!r}") from exc
    else:
        parsed = int(raw_value)
    if parsed <= 0:
        raise ConfigurationError(f"{name} must be a positive integer, got {raw_value!r}")
    return parsed


def parse_visible_llm_providers(raw: str | Sequence[str] | None) -> tuple[str, ...]:
    """Parse ``llm_visible_providers`` into an ordered tuple of normalized provider keys."""
    if raw is None:
        return ()
    tokens: list[str]
    if isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned or cleaned.lower() == "all":
            return ()
        tokens = [part.strip() for part in cleaned.split(",") if part.strip()]
    else:
        tokens = [str(part).strip() for part in raw if str(part).strip()]
    resolved: list[str] = []
    for tok in tokens:
        try:
            norm = _normalize_llm_provider(tok)
        except ConfigurationError:
            continue
        if norm not in resolved:
            resolved.append(norm)
    return tuple(resolved)


def get_local_llm_config(
    provider: str | None = None,
    base_url: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    timeout: float | str | None = None,
    verify_ssl: bool | str | Path | None = None,
    temperature: float | str | None = None,
    max_tokens: int | str | None = None,
    *,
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
    ms_client_cert_password: str | None = None,
    ms_account: str | None = None,
    ms_oauth_scope: str | None = None,
    ms_authority_host: str | None = None,
    ms_d2e_url: str | None = None,
    ms_environment_id: str | None = None,
    ms_agent_schema: str | None = None,
    ms_directline_user_id: str | None = None,
    agent_presets: str | Sequence[Mapping[str, Any]] | tuple[CopilotAgentPreset, ...] | None = None,
) -> LocalLLMConfig:
    """Load AI analyst configuration from explicit arguments, environment variables, or settings.

    Supports ``ollama``, ``openai``, ``gemini``, ``m365_copilot``,
    ``copilot_studio``, ``copilot_directline``, and ``security_copilot``.
    """
    resolved_visible = parse_visible_llm_providers(_eff_setting("llm_visible_providers"))
    effective_provider_setting = _eff_setting("rf_llm_provider")
    raw_provider = provider if provider is not None else effective_provider_setting
    if not _clean_optional_str(raw_provider) and resolved_visible:
        resolved_provider = resolved_visible[0]
    else:
        resolved_provider = _normalize_llm_provider(raw_provider)

    resolved_graph_url = (
        _clean_optional_str(ms_graph_base_url)
        or _eff_setting("ms_copilot_graph_base_url")
        or DEFAULT_M365_COPILOT_GRAPH_URL
    ).rstrip("/")
    resolved_dl_url = (
        _clean_optional_str(ms_directline_url)
        or _eff_setting("ms_copilot_directline_url")
        or DEFAULT_COPILOT_DIRECTLINE_URL
    ).rstrip("/")
    resolved_authority_host = (
        _clean_optional_str(ms_authority_host)
        or _eff_setting("ms_copilot_authority_host")
        or DEFAULT_MS_AUTHORITY_HOST
    ).rstrip("/")
    resolved_tenant_id = (
        _clean_optional_str(ms_tenant_id)
        if ms_tenant_id is not None
        else (_clean_optional_str(_eff_setting("ms_copilot_tenant_id")) or "")
    ) or ""
    resolved_client_id = (
        _clean_optional_str(ms_client_id)
        if ms_client_id is not None
        else (_clean_optional_str(_eff_setting("ms_copilot_client_id")) or "")
    ) or ""
    resolved_client_secret = (
        _clean_optional_str(ms_client_secret)
        if ms_client_secret is not None
        else _eff_setting("ms_copilot_client_secret")
    )
    resolved_client_cert_path = (
        _clean_optional_str(ms_client_cert_path)
        if ms_client_cert_path is not None
        else _eff_setting("ms_copilot_client_cert_path")
    )
    resolved_client_cert_password = (
        _clean_optional_str(ms_client_cert_password)
        if ms_client_cert_password is not None
        else _eff_setting("ms_copilot_client_cert_password")
    )
    resolved_account = (
        _clean_optional_str(ms_account)
        if ms_account is not None
        else _eff_setting("ms_copilot_account")
    )
    resolved_oauth_scope = (
        _clean_optional_str(ms_oauth_scope)
        if ms_oauth_scope is not None
        else _eff_setting("ms_copilot_oauth_scope")
    )
    resolved_d2e_url = (
        _clean_optional_str(ms_d2e_url)
        if ms_d2e_url is not None
        else _eff_setting("ms_copilot_d2e_url")
    )
    resolved_environment_id = (
        _clean_optional_str(ms_environment_id)
        if ms_environment_id is not None
        else _eff_setting("ms_copilot_environment_id")
    )
    resolved_agent_schema = (
        _clean_optional_str(ms_agent_schema)
        if ms_agent_schema is not None
        else _eff_setting("ms_copilot_agent_schema")
    )
    resolved_dl_user_id = (
        _clean_optional_str(ms_directline_user_id)
        if ms_directline_user_id is not None
        else _eff_setting("ms_copilot_directline_user_id")
    )

    resolved_token_endpoint = (
        _clean_optional_str(ms_token_endpoint)
        if ms_token_endpoint is not None
        else _eff_setting("ms_copilot_token_endpoint")
    )
    effective_base_url = _clean_optional_str(_eff_setting("rf_llm_base_url"))
    setting_provider_norm: str | None = None
    if _clean_optional_str(effective_provider_setting):
        try:
            setting_provider_norm = _normalize_llm_provider(effective_provider_setting)
        except ConfigurationError:
            setting_provider_norm = None

    if resolved_provider == "openai":
        default_url = DEFAULT_OPENAI_BASE_URL
    elif resolved_provider == "gemini":
        default_url = DEFAULT_GEMINI_BASE_URL
    elif resolved_provider in ("m365_copilot", "security_copilot"):
        default_url = resolved_graph_url
    elif resolved_provider == "copilot_studio":
        built_d2e = ""
        if not resolved_d2e_url and resolved_environment_id and resolved_agent_schema:
            try:
                built_d2e = build_copilot_d2e_url(
                    resolved_environment_id,
                    resolved_agent_schema,
                    authority_host=resolved_authority_host,
                )
            except ConfigurationError:
                built_d2e = ""
        default_url = (
            resolved_d2e_url
            or (effective_base_url if is_copilot_d2e_url(effective_base_url) else "")
            or (resolved_token_endpoint if is_copilot_d2e_url(resolved_token_endpoint) else "")
            or built_d2e
            or resolved_token_endpoint
            or ""
        )
    elif resolved_provider == "copilot_directline":
        default_url = resolved_dl_url
    elif resolved_provider not in SUPPORTED_LLM_PROVIDERS:
        from soclens.ai_providers.registry import get_ai_provider

        _ai_plugin = get_ai_provider(resolved_provider)
        default_url = _ai_plugin.default_base_url if _ai_plugin is not None else DEFAULT_OLLAMA_BASE_URL
    else:
        default_url = DEFAULT_OLLAMA_BASE_URL

    if resolved_provider in ("ollama", "openai"):
        env_base_url = effective_base_url
    elif resolved_provider == "gemini":
        env_base_url = _clean_optional_str(os.environ.get("GEMINI_BASE_URL")) or (
            effective_base_url if setting_provider_norm == "gemini" else None
        )
    elif resolved_provider in ("copilot_studio", "copilot_directline"):
        env_base_url = (
            effective_base_url
            if (setting_provider_norm == resolved_provider or is_copilot_d2e_url(effective_base_url))
            else None
        )
    elif resolved_provider not in SUPPORTED_LLM_PROVIDERS:
        env_base_url = effective_base_url if setting_provider_norm == resolved_provider else None
    else:
        env_base_url = None
    raw_url = _clean_optional_str(base_url) or env_base_url or default_url
    if raw_url and not raw_url.lower().startswith(("http://", "https://")):
        scheme = (
            "https://"
            if resolved_provider in COPILOT_LLM_PROVIDERS
            or resolved_provider == "gemini"
            or resolved_provider not in SUPPORTED_LLM_PROVIDERS
            else "http://"
        )
        raw_url = f"{scheme}{raw_url}"
    normalized_url = raw_url.rstrip("/")

    explicit_model = normalize_llm_model_name(model)
    setting_model = normalize_llm_model_name(_eff_setting("rf_llm_model"))
    env_gemini_model = (
        normalize_llm_model_name(os.environ.get("GEMINI_MODEL"))
        if resolved_provider == "gemini"
        else None
    )
    plugin_default_model: str | None = None
    if resolved_provider not in SUPPORTED_LLM_PROVIDERS:
        from soclens.ai_providers.registry import get_ai_provider

        _m_plugin = get_ai_provider(resolved_provider)
        if _m_plugin is not None and _m_plugin.default_model:
            plugin_default_model = _m_plugin.default_model
    resolved_model = (
        explicit_model
        or setting_model
        or env_gemini_model
        or (DEFAULT_GEMINI_MODEL if resolved_provider == "gemini" else plugin_default_model)
    )
    if api_key is not None:
        resolved_api_key = _clean_optional_str(api_key)
    elif resolved_provider == "gemini":
        resolved_api_key = _eff_setting("gemini_api_key") or _eff_setting(
            "rf_llm_api_key"
        )
    elif resolved_provider not in SUPPORTED_LLM_PROVIDERS:
        from soclens.ai_providers.registry import get_ai_provider

        _k_plugin = get_ai_provider(resolved_provider)
        resolved_api_key = (
            _k_plugin.resolve_api_key() if _k_plugin is not None else None
        ) or _eff_setting("rf_llm_api_key")
    else:
        resolved_api_key = _eff_setting("rf_llm_api_key")
    raw_timeout: float | str | None = (
        timeout if timeout is not None else os.environ.get("RF_LLM_TIMEOUT")
    )
    resolved_timeout = _parse_positive_float(raw_timeout, default=120.0, name="RF_LLM_TIMEOUT")

    if verify_ssl is not None:
        resolved_verify: bool | str = parse_ssl_verify(verify_ssl, default=True)
    elif is_global_insecure_ssl():
        resolved_verify = False
    else:
        configured_verify = _eff_setting("rf_llm_verify_ssl")
        if configured_verify is not None:
            resolved_verify = parse_ssl_verify(configured_verify, default=True)
        else:
            resolved_verify = get_rf_verify_ssl()

    raw_temp: float | str | None = (
        temperature if temperature is not None else os.environ.get("RF_LLM_TEMPERATURE")
    )
    resolved_temp = _parse_temperature(raw_temp, default=0.2)

    raw_max_tokens: int | str | None = (
        max_tokens if max_tokens is not None else os.environ.get("RF_LLM_MAX_TOKENS")
    )
    resolved_max_tokens = _parse_optional_positive_int(raw_max_tokens, name="RF_LLM_MAX_TOKENS")

    raw_auth_mode = (
        _clean_optional_str(ms_auth_mode)
        if ms_auth_mode is not None
        else _eff_setting("ms_copilot_auth_mode")
    )
    resolved_auth_mode = (raw_auth_mode or "token").strip().lower()
    if resolved_auth_mode not in MS_COPILOT_AUTH_MODES:
        raise ConfigurationError(
            f"Unsupported ms_copilot_auth_mode '{resolved_auth_mode}'. "
            f"Expected one of: {', '.join(MS_COPILOT_AUTH_MODES)}."
        )

    resolved_ms_token = (
        _clean_optional_str(ms_bearer_token)
        if ms_bearer_token is not None
        else _eff_setting("ms_copilot_bearer_token")
    )
    resolved_dl_secret = (
        _clean_optional_str(ms_directline_secret)
        if ms_directline_secret is not None
        else _eff_setting("ms_copilot_directline_secret")
    )
    resolved_sec_ws = (
        _clean_optional_str(ms_security_workspace)
        if ms_security_workspace is not None
        else _eff_setting("ms_security_copilot_workspace")
    ) or "default"

    raw_poll = (
        ms_security_poll_interval
        if ms_security_poll_interval is not None
        else _eff_setting("ms_security_copilot_poll_interval")
    )
    resolved_poll = _parse_positive_float(
        raw_poll, default=2.0, name="SOCLENS_MS_SECURITY_COPILOT_POLL_INTERVAL"
    )

    if isinstance(ms_web_grounding, bool):
        resolved_web_grounding = ms_web_grounding
    else:
        raw_wg = (
            ms_web_grounding
            if ms_web_grounding is not None
            else _eff_setting("ms_copilot_web_grounding")
        )
        resolved_web_grounding = (
            True
            if raw_wg is None or not str(raw_wg).strip()
            else str(raw_wg).strip().lower() in ("1", "true", "yes", "on")
        )

    resolved_presets: tuple[CopilotAgentPreset, ...]
    if isinstance(agent_presets, tuple) and all(
        isinstance(p, CopilotAgentPreset) for p in agent_presets
    ):
        resolved_presets = agent_presets
    elif agent_presets is not None:
        resolved_presets = parse_copilot_agent_presets(agent_presets)  # type: ignore[arg-type]
    else:
        try:
            resolved_presets = parse_copilot_agent_presets(
                _eff_setting("ms_copilot_agents_json")
            )
        except ConfigurationError:
            resolved_presets = ()

    return LocalLLMConfig(
        provider=resolved_provider,
        base_url=normalized_url,
        model=resolved_model,
        api_key=resolved_api_key,
        timeout=resolved_timeout,
        verify_ssl=resolved_verify,
        temperature=resolved_temp,
        max_tokens=resolved_max_tokens,
        ms_auth_mode=resolved_auth_mode,
        ms_bearer_token=resolved_ms_token,
        ms_graph_base_url=resolved_graph_url,
        ms_web_grounding=resolved_web_grounding,
        ms_directline_url=resolved_dl_url,
        ms_token_endpoint=resolved_token_endpoint,
        ms_directline_secret=resolved_dl_secret,
        ms_security_workspace=resolved_sec_ws,
        ms_security_poll_interval=resolved_poll,
        ms_tenant_id=resolved_tenant_id,
        ms_client_id=resolved_client_id,
        ms_client_secret=resolved_client_secret,
        ms_client_cert_path=resolved_client_cert_path,
        ms_client_cert_password=resolved_client_cert_password,
        ms_account=resolved_account,
        ms_oauth_scope=resolved_oauth_scope,
        ms_authority_host=resolved_authority_host,
        ms_d2e_url=resolved_d2e_url,
        ms_environment_id=resolved_environment_id,
        ms_agent_schema=resolved_agent_schema,
        ms_directline_user_id=resolved_dl_user_id,
        agent_presets=resolved_presets,
        visible_providers=resolved_visible,
    )
