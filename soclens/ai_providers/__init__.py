"""Pluggable AI / LLM provider framework for SOCLens."""

from __future__ import annotations

from soclens.ai_providers import builtins as _builtins  # noqa: F401
from soclens.ai_providers.base import (
    AIProviderCapabilities,
    AIProviderHealthStatus,
    BaseAIProvider,
)
from soclens.ai_providers.builtins import (
    AnthropicClaudeAIProvider,
    CopilotDirectLineAIProvider,
    CopilotStudioAIProvider,
    GeminiAIProvider,
    M365CopilotAIProvider,
    OllamaAIProvider,
    OpenAICompatAIProvider,
    SecurityCopilotAIProvider,
)
from soclens.ai_providers.registry import (
    DEFAULT_AI_PROVIDER_REGISTRY,
    AIProviderRegistry,
    get_ai_provider,
    list_ai_providers,
    register_ai_provider,
)

__all__ = [
    "AIProviderCapabilities",
    "AIProviderHealthStatus",
    "AIProviderRegistry",
    "AnthropicClaudeAIProvider",
    "BaseAIProvider",
    "CopilotDirectLineAIProvider",
    "CopilotStudioAIProvider",
    "DEFAULT_AI_PROVIDER_REGISTRY",
    "GeminiAIProvider",
    "M365CopilotAIProvider",
    "OllamaAIProvider",
    "OpenAICompatAIProvider",
    "SecurityCopilotAIProvider",
    "get_ai_provider",
    "list_ai_providers",
    "register_ai_provider",
]
