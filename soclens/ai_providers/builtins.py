"""Built-in AI provider descriptors plus native Anthropic Messages API plugin."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from soclens.ai_providers.base import AIProviderCapabilities, BaseAIProvider
from soclens.ai_providers.registry import register_ai_provider
from soclens.core_config.config import DEFAULT_GEMINI_MODEL, get_effective_setting
from soclens.core_config.settings import SettingSpec


class _BuiltinTransportDescriptor(BaseAIProvider):
    """Descriptor wrapping one of SOCLens's 7 built-in transports in ``LocalLLMClient``."""

    is_builtin_transport = True

    def list_models(self, client: Any) -> list[str]:
        return list(client.list_models())

    def chat_turn(
        self,
        client: Any,
        messages: Sequence[Mapping[str, Any]],
        *,
        model: str | None = None,
        system_prompt: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: str | Mapping[str, Any] | None = None,
        stream_callback: Callable[[str], None] | None = None,
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
        conversation_id: str | None = None,
    ) -> dict[str, Any]:
        return dict(
            client.chat(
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
        )


@register_ai_provider
class OllamaAIProvider(_BuiltinTransportDescriptor):
    provider_id = "ollama"
    display_name = "Ollama (Local LLM)"
    default_base_url = "http://localhost:11434"
    capabilities = AIProviderCapabilities(
        supports_streaming=True,
        supports_native_tools=True,
        supports_thinking=True,
        auth_kind="none",
    )
    description = "Local air-gapped Ollama inference server (/api/chat & /api/tags)."


@register_ai_provider
class OpenAICompatAIProvider(_BuiltinTransportDescriptor):
    provider_id = "openai"
    aliases = ("openai-compatible", "openai_compatible")
    display_name = "OpenAI / OpenAI-Compatible"
    default_base_url = "https://api.openai.com/v1"
    capabilities = AIProviderCapabilities(
        supports_streaming=True,
        supports_native_tools=True,
        supports_thinking=True,
        auth_kind="api_key",
    )
    description = "OpenAI, Azure OpenAI, vLLM, LM Studio, LiteLLM, or any /v1/chat/completions endpoint."


@register_ai_provider
class GeminiAIProvider(_BuiltinTransportDescriptor):
    provider_id = "gemini"
    aliases = ("google", "google_gemini", "google-gemini", "gemini-api", "gemini_api")
    display_name = "Google Gemini API"
    default_base_url = "https://generativelanguage.googleapis.com/v1beta"
    default_model = DEFAULT_GEMINI_MODEL
    capabilities = AIProviderCapabilities(
        supports_streaming=True,
        supports_native_tools=True,
        supports_thinking=True,
        auth_kind="api_key",
    )
    description = "Google Gemini generateContent / streamGenerateContent API with native function calling."


@register_ai_provider
class M365CopilotAIProvider(_BuiltinTransportDescriptor):
    provider_id = "m365_copilot"
    aliases = ("copilot", "m365", "m365-copilot", "enterprise_copilot")
    display_name = "Microsoft 365 Copilot"
    default_base_url = "https://graph.microsoft.com/beta"
    capabilities = AIProviderCapabilities(
        supports_streaming=True,
        supports_native_tools=False,
        supports_thinking=True,
        is_conversational_session=True,
        auth_kind="oauth",
    )
    description = "Microsoft 365 Enterprise Copilot Chat via Microsoft Graph."


@register_ai_provider
class CopilotStudioAIProvider(_BuiltinTransportDescriptor):
    provider_id = "copilot_studio"
    aliases = ("copilot-studio", "d2e")
    display_name = "Microsoft Copilot Studio (Direct-to-Engine)"
    capabilities = AIProviderCapabilities(
        supports_streaming=True,
        supports_native_tools=False,
        supports_thinking=True,
        is_conversational_session=True,
        auth_kind="oauth",
    )
    description = "Microsoft Copilot Studio Direct-to-Engine authenticated agents."


@register_ai_provider
class CopilotDirectLineAIProvider(_BuiltinTransportDescriptor):
    provider_id = "copilot_directline"
    aliases = ("directline", "copilot-directline")
    display_name = "Microsoft Copilot Studio (Direct Line)"
    default_base_url = "https://directline.botframework.com/v3/directline"
    capabilities = AIProviderCapabilities(
        supports_streaming=False,
        supports_native_tools=False,
        supports_thinking=True,
        is_conversational_session=True,
        auth_kind="bearer",
    )
    description = "Bot Framework Direct Line v3 transport for Copilot Studio custom agents."


@register_ai_provider
class SecurityCopilotAIProvider(_BuiltinTransportDescriptor):
    provider_id = "security_copilot"
    aliases = ("security-copilot", "sec_copilot", "secops")
    display_name = "Microsoft Security Copilot"
    capabilities = AIProviderCapabilities(
        supports_streaming=False,
        supports_native_tools=False,
        supports_thinking=True,
        is_conversational_session=True,
        auth_kind="oauth",
    )
    description = "Microsoft Security Copilot workspace sessions and prompt evaluations."


@register_ai_provider
class AnthropicClaudeAIProvider(BaseAIProvider):
    """First-class plugin implementing the native Anthropic Claude ``/v1/messages`` API.

    Demonstrates that a complete new AI provider (with native tool use, thinking blocks,
    and settings registration) lives in a single self-contained plugin class.
    """

    provider_id = "anthropic"
    aliases = ("claude", "anthropic_claude")
    display_name = "Anthropic Claude (Messages API)"
    default_base_url = "https://api.anthropic.com"
    default_model = "claude-sonnet-4-20250514"
    is_builtin_transport = False
    capabilities = AIProviderCapabilities(
        supports_streaming=False,
        supports_native_tools=True,
        supports_thinking=True,
        auth_kind="api_key",
    )
    description = "Native Anthropic Claude /v1/messages API with tool_use & thinking block support."

    def setting_specs(self) -> Sequence[SettingSpec]:
        return (
            SettingSpec(
                key="anthropic_api_key",
                category="ai",
                label="Anthropic API Key",
                env_vars=("ANTHROPIC_API_KEY",),
                secret=True,
                description="Anthropic Claude API key (used when AI Provider is set to 'anthropic').",
            ),
        )

    def resolve_api_key(self, explicit: str | None = None) -> str | None:
        if explicit and explicit.strip():
            return explicit.strip()
        return get_effective_setting("anthropic_api_key") or get_effective_setting("rf_llm_api_key")

    def list_models(self, client: Any) -> list[str]:
        cfg_model = (client.config.model or "").strip()
        defaults = [
            "claude-sonnet-4-20250514",
            "claude-3-7-sonnet-latest",
            "claude-3-5-haiku-latest",
        ]
        if cfg_model and cfg_model not in defaults:
            return [cfg_model, *defaults]
        return defaults

    def chat_turn(
        self,
        client: Any,
        messages: Sequence[Mapping[str, Any]],
        *,
        model: str | None = None,
        system_prompt: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: str | Mapping[str, Any] | None = None,
        stream_callback: Callable[[str], None] | None = None,
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
        conversation_id: str | None = None,
    ) -> dict[str, Any]:
        from soclens.llm_runtime import LocalLLMConfigError, LocalLLMError

        api_key = self.resolve_api_key(client.config.api_key)
        if not api_key:
            raise LocalLLMConfigError(
                "Anthropic API key is required. Set ANTHROPIC_API_KEY or 'anthropic_api_key' in Settings."
            )
        selected_model = (model or client.config.model or self.default_model).strip()
        base = (client.config.base_url or self.default_base_url).rstrip("/")
        url = f"{base}/v1/messages" if not base.endswith("/v1/messages") else base

        system_parts: list[str] = []
        if system_prompt and system_prompt.strip():
            system_parts.append(system_prompt.strip())

        anth_messages: list[dict[str, Any]] = []
        for msg in messages:
            role = str(msg.get("role") or "user").strip().lower()
            raw_content = "" if msg.get("content") is None else str(msg.get("content"))
            if role == "system":
                if raw_content.strip():
                    system_parts.append(raw_content.strip())
                continue
            if role == "tool":
                anth_messages.append(
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": str(msg.get("tool_call_id") or "tool_1"),
                                "content": raw_content,
                            }
                        ],
                    }
                )
                continue
            if role == "assistant":
                blocks: list[dict[str, Any]] = []
                if raw_content:
                    blocks.append({"type": "text", "text": raw_content})
                for tc in msg.get("tool_calls") or ():
                    fn = tc.get("function") if isinstance(tc.get("function"), Mapping) else tc
                    raw_args = fn.get("arguments", {}) if isinstance(fn, Mapping) else {}
                    if isinstance(raw_args, str):
                        try:
                            parsed_args = json.loads(raw_args)
                        except ValueError:
                            parsed_args = {}
                    elif isinstance(raw_args, Mapping):
                        parsed_args = dict(raw_args)
                    else:
                        parsed_args = {}
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": str(tc.get("id") or "call_1"),
                            "name": str((fn.get("name") if isinstance(fn, Mapping) else "") or ""),
                            "input": parsed_args,
                        }
                    )
                if blocks:
                    anth_messages.append({"role": "assistant", "content": blocks})
                continue
            anth_messages.append({"role": "user", "content": raw_content})

        payload: dict[str, Any] = {
            "model": selected_model,
            "max_tokens": int(max_tokens or client.config.max_tokens or 4096),
            "messages": anth_messages,
        }
        if system_parts:
            payload["system"] = "\n\n".join(system_parts)
        if temperature is not None or client.config.temperature is not None:
            payload["temperature"] = float(
                client.config.temperature if temperature is None else temperature
            )

        if tools:
            anth_tools: list[dict[str, Any]] = []
            for t in tools:
                fn_spec = t.get("function") if isinstance(t.get("function"), Mapping) else t
                if isinstance(fn_spec, Mapping) and fn_spec.get("name"):
                    anth_tools.append(
                        {
                            "name": str(fn_spec["name"]),
                            "description": str(fn_spec.get("description") or ""),
                            "input_schema": dict(
                                fn_spec.get("parameters") or {"type": "object", "properties": {}}
                            ),
                        }
                    )
            if anth_tools:
                payload["tools"] = anth_tools

        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        if status_callback is not None:
            status_callback(f"Waiting on Anthropic ({selected_model})…")

        resp = client._request("POST", url, json_payload=payload, extra_headers=headers)
        try:
            data = resp.json()
        except ValueError as exc:
            raise LocalLLMError(
                f"Invalid JSON from Anthropic {url}: {exc}",
                status_code=resp.status_code,
                provider=self.provider_id,
                endpoint=url,
            ) from exc
        finally:
            resp.close()

        text_parts: list[str] = []
        think_parts: list[str] = []
        tool_calls: list[dict[str, Any]] = []
        for block in data.get("content") or ():
            if not isinstance(block, Mapping):
                continue
            btype = str(block.get("type") or "")
            if btype == "text":
                txt = str(block.get("text") or "")
                if txt:
                    text_parts.append(txt)
                    if stream_callback is not None:
                        stream_callback(txt)
            elif btype == "thinking":
                th = str(block.get("thinking") or "")
                if th:
                    think_parts.append(th)
                    if thinking_callback is not None:
                        thinking_callback(th)
            elif btype == "tool_use":
                inp = block.get("input")
                tool_calls.append(
                    {
                        "id": str(block.get("id") or f"anth_{len(tool_calls) + 1}"),
                        "name": str(block.get("name") or ""),
                        "arguments": dict(inp) if isinstance(inp, Mapping) else {},
                    }
                )

        out: dict[str, Any] = {
            "content": "".join(text_parts),
            "model": str(data.get("model") or selected_model),
            "provider": self.provider_id,
            "done": True,
        }
        if tool_calls:
            out["tool_calls"] = tool_calls
        if think_parts:
            out["thinking"] = "\n".join(think_parts)
        return out
