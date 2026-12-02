"""Copy-paste starter template for integrating any new AI / LLM provider into SOCLens.

Create a file such as ``soclens/ai_providers/bedrock_claude.py`` (or install a package
advertising ``[project.entry-points."soclens.ai_providers"]``) and decorate your class
with ``@register_ai_provider``.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from soclens.ai_providers.base import AIProviderCapabilities, BaseAIProvider
from soclens.core_config.config import get_effective_setting
from soclens.core_config.settings import SettingSpec


class ExampleCustomAIProvider(BaseAIProvider):
    """Reference skeleton showing how to add a custom AI / LLM backend in ~50 lines."""

    provider_id = "example_ai"
    display_name = "Example Enterprise AI Gateway"
    default_base_url = "https://llm-gateway.corp.internal"
    default_model = "sec-analyst-v1"
    capabilities = AIProviderCapabilities(
        supports_streaming=False,
        supports_native_tools=True,
        supports_thinking=False,
        auth_kind="api_key",
    )
    description = "Reference starter template for custom enterprise LLM gateways."

    def setting_specs(self) -> Sequence[SettingSpec]:
        return (
            SettingSpec(
                key="example_ai_api_key",
                category="ai",
                label="Example AI Gateway Key",
                env_vars=("EXAMPLE_AI_API_KEY",),
                secret=True,
                description="API token for the Example Enterprise AI Gateway.",
            ),
        )

    def resolve_api_key(self, explicit: str | None = None) -> str | None:
        if explicit and explicit.strip():
            return explicit.strip()
        return get_effective_setting("example_ai_api_key")

    def list_models(self, client: Any) -> list[str]:
        return [self.default_model]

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
        reply = f"[{self.display_name}] Received {len(messages)} message(s)."
        if stream_callback is not None:
            stream_callback(reply)
        return {
            "content": reply,
            "model": model or self.default_model,
            "provider": self.provider_id,
            "done": True,
        }
