"""Thread-safe registry and entry-point discovery for pluggable AI / LLM providers."""

from __future__ import annotations

import importlib.metadata
import logging
import re
import threading
from typing import TypeVar

from soclens.ai_providers.base import BaseAIProvider
from soclens.core_config.settings import register_setting_specs

logger = logging.getLogger("soclens.ai_providers")

_PROVIDER_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,47}$")
_TProvider = TypeVar("_TProvider", bound=BaseAIProvider)


class AIProviderRegistry:
    """Central registry for built-in and plugin AI / LLM providers."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._providers: dict[str, BaseAIProvider] = {}
        self._aliases: dict[str, str] = {}
        self._entrypoints_loaded = False

    def register(self, provider: BaseAIProvider, *, replace: bool = False) -> BaseAIProvider:
        pid = (provider.provider_id or "").strip().lower()
        if not _PROVIDER_ID_RE.match(pid):
            raise ValueError(
                f"Invalid provider_id {provider.provider_id!r}; expected lowercase snake_case."
            )

        with self._lock:
            if pid in self._providers and not replace:
                return self._providers[pid]
            self._providers[pid] = provider
            for alias in provider.aliases:
                clean_alias = str(alias or "").strip().lower()
                if clean_alias:
                    self._aliases[clean_alias] = pid

        specs = tuple(provider.setting_specs())
        if specs:
            register_setting_specs(specs)
        return provider

    def unregister(self, provider_id: str) -> bool:
        pid = (provider_id or "").strip().lower()
        with self._lock:
            removed = self._providers.pop(pid, None)
            if removed is not None:
                self._aliases = {k: v for k, v in self._aliases.items() if v != pid}
                return True
            return False

    def resolve_id(self, raw_provider: str | None) -> str | None:
        self.discover_entrypoints()
        cleaned = (raw_provider or "").strip().lower()
        if not cleaned:
            return None
        with self._lock:
            if cleaned in self._providers:
                return cleaned
            return self._aliases.get(cleaned)

    def get(self, provider_id: str | None) -> BaseAIProvider | None:
        resolved = self.resolve_id(provider_id)
        if not resolved:
            return None
        with self._lock:
            return self._providers.get(resolved)

    def list_all(self) -> list[BaseAIProvider]:
        self.discover_entrypoints()
        with self._lock:
            items = list(self._providers.values())
        return sorted(items, key=lambda p: p.provider_id)

    def provider_ids(self) -> frozenset[str]:
        self.discover_entrypoints()
        with self._lock:
            return frozenset(self._providers.keys())

    def discover_entrypoints(self, *, group: str = "soclens.ai_providers") -> int:
        with self._lock:
            if self._entrypoints_loaded:
                return 0
            self._entrypoints_loaded = True

        loaded = 0
        try:
            eps = importlib.metadata.entry_points(group=group)
        except Exception:
            return 0

        for ep in eps:
            try:
                target = ep.load()
                instance = target() if isinstance(target, type) else target
                if isinstance(instance, BaseAIProvider):
                    self.register(instance, replace=False)
                    loaded += 1
            except Exception as exc:
                logger.warning("Failed to load AI provider plugin '%s': %s", ep.name, exc)
        return loaded


DEFAULT_AI_PROVIDER_REGISTRY = AIProviderRegistry()


def register_ai_provider[TProvider: BaseAIProvider](
    target: type[TProvider] | TProvider,
    *,
    replace: bool = False,
) -> type[TProvider] | TProvider:
    """Class decorator or function to register a ``BaseAIProvider`` in the global registry."""
    if isinstance(target, type):
        instance = target()
        DEFAULT_AI_PROVIDER_REGISTRY.register(instance, replace=replace)
        return target
    DEFAULT_AI_PROVIDER_REGISTRY.register(target, replace=replace)
    return target


def get_ai_provider(provider_id: str | None) -> BaseAIProvider | None:
    return DEFAULT_AI_PROVIDER_REGISTRY.get(provider_id)


def list_ai_providers() -> list[BaseAIProvider]:
    return DEFAULT_AI_PROVIDER_REGISTRY.list_all()
