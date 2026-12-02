"""Base protocols and capabilities metadata for pluggable AI / LLM providers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from soclens.core_config.settings import SettingSpec

if TYPE_CHECKING:
    from soclens.core_config.config import LocalLLMConfig


@dataclass(frozen=True)
class AIProviderCapabilities:
    """Declarative feature flags describing an AI provider's transport capabilities."""

    supports_streaming: bool = True
    supports_native_tools: bool = True
    supports_thinking: bool = False
    supports_system_prompt: bool = True
    is_conversational_session: bool = False
    auth_kind: str = "api_key"  # "none" | "api_key" | "oauth" | "bearer"

    def to_dict(self) -> dict[str, Any]:
        return {
            "supports_streaming": self.supports_streaming,
            "supports_native_tools": self.supports_native_tools,
            "supports_thinking": self.supports_thinking,
            "supports_system_prompt": self.supports_system_prompt,
            "is_conversational_session": self.is_conversational_session,
            "auth_kind": self.auth_kind,
        }


@dataclass(frozen=True)
class AIProviderHealthStatus:
    """Structured readiness report for an AI provider plugin."""

    provider_id: str
    configured: bool
    ok: bool
    detail: str
    models: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "configured": self.configured,
            "ok": self.ok,
            "detail": self.detail,
            "models": list(self.models),
            "metadata": dict(self.metadata),
        }


class BaseAIProvider(ABC):
    """Abstract base class for pluggable AI / LLM providers in SOCLens.

    To integrate a new AI provider (e.g., Anthropic Claude native Messages API,
    AWS Bedrock Converse, Mistral, or an internal enterprise LLM gateway):
    1. Subclass ``BaseAIProvider`` and set ``provider_id``, ``display_name``, and ``default_base_url``.
    2. Optionally declare ``setting_specs()`` for provider-specific encrypted settings/env vars.
    3. Implement ``list_models()`` and ``chat_turn()``.
    4. Decorate with ``@register_ai_provider`` (or advertise via ``soclens.ai_providers`` entry point).
    ``LocalLLMClient``, ``SocAgentOrchestrator``, ``soclens llm``, and the Web UI model picker
    will all route to it automatically.
    """

    provider_id: str = ""
    aliases: tuple[str, ...] = ()
    display_name: str = ""
    default_base_url: str = ""
    default_model: str = ""
    is_builtin_transport: bool = False
    capabilities: AIProviderCapabilities = AIProviderCapabilities()
    description: str = ""

    def setting_specs(self) -> Sequence[SettingSpec]:
        """Return optional provider-specific ``SettingSpec`` definitions."""
        return ()

    def resolve_api_key(self, explicit: str | None = None) -> str | None:
        """Resolve an optional API key/token from explicit arg or ``soclens.core_config.config``."""
        if explicit and explicit.strip():
            return explicit.strip()
        return None

    def is_configured(self, config: LocalLLMConfig | None = None) -> bool:
        """Return True when the provider has sufficient credentials/endpoints to run."""
        if self.capabilities.auth_kind == "none":
            return True
        if config is not None and config.api_key:
            return True
        return bool(self.resolve_api_key())

    @abstractmethod
    def list_models(self, client: Any) -> list[str]:
        """Return available model identifiers using ``client`` (``LocalLLMClient``)."""

    @abstractmethod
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
        """Execute a single chat/tool turn and return a canonical SOCLens turn dict.

        Canonical return keys:
        - ``content`` (``str``): Assistant visible reply text.
        - ``tool_calls`` (``list[dict]``, optional): Normalized ``[{"id", "name", "arguments"}]``.
        - ``thinking`` (``str``, optional): Reasoning/thinking trace text.
        - ``model`` (``str``): Effective model identifier.
        - ``provider`` (``str``): ``self.provider_id``.
        - ``done`` (``bool``): ``True`` when the turn finished cleanly.
        """

    def metadata_dict(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "aliases": list(self.aliases),
            "display_name": self.display_name or self.provider_id,
            "default_base_url": self.default_base_url,
            "default_model": self.default_model,
            "is_builtin_transport": self.is_builtin_transport,
            "capabilities": self.capabilities.to_dict(),
            "setting_keys": [spec.key for spec in self.setting_specs()],
            "description": self.description,
        }
