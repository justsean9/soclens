"""Thread-safe registry and entry-point loader for pluggable SOC security connectors."""

from __future__ import annotations

import importlib.metadata
import logging
import re
import threading
from typing import TypeVar

from soclens.agent.policy import register_readonly_tool_names
from soclens.core_config.settings import register_setting_specs
from soclens.integrations.base import VALID_CONNECTOR_CATEGORIES, BaseSecurityConnector

logger = logging.getLogger("soclens.integrations")

_CONNECTOR_ID_RE = re.compile(r"^[a-z][a-z0-9_]{1,47}$")
_TConnector = TypeVar("_TConnector", bound=BaseSecurityConnector)


class ConnectorRegistry:
    """Central registry managing built-in and third-party EDR/SIEM/TI connectors."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._connectors: dict[str, BaseSecurityConnector] = {}
        self._entrypoints_loaded = False

    def register(self, connector: BaseSecurityConnector, *, replace: bool = False) -> BaseSecurityConnector:
        """Validate and register a ``BaseSecurityConnector`` instance and its settings/tools."""
        cid = (connector.connector_id or "").strip().lower()
        if not _CONNECTOR_ID_RE.match(cid):
            raise ValueError(
                f"Invalid connector_id {connector.connector_id!r}; expected lowercase snake_case."
            )
        if connector.category not in VALID_CONNECTOR_CATEGORIES:
            raise ValueError(
                f"Invalid connector category {connector.category!r} for '{cid}'."
            )

        with self._lock:
            if cid in self._connectors and not replace:
                return self._connectors[cid]
            self._connectors[cid] = connector

        specs = tuple(connector.setting_specs())
        if specs:
            register_setting_specs(specs)

        try:
            ro_tools = tuple(connector.readonly_tools())
        except Exception:
            ro_tools = ()
        if ro_tools:
            register_readonly_tool_names([t.name for t in ro_tools])

        return connector

    def unregister(self, connector_id: str) -> bool:
        cid = (connector_id or "").strip().lower()
        with self._lock:
            return self._connectors.pop(cid, None) is not None

    def get(self, connector_id: str) -> BaseSecurityConnector | None:
        self.discover_entrypoints()
        cid = (connector_id or "").strip().lower()
        with self._lock:
            return self._connectors.get(cid)

    def list_all(self, *, category: str | None = None) -> list[BaseSecurityConnector]:
        self.discover_entrypoints()
        cat_filter = (category or "").strip().lower()
        with self._lock:
            items = list(self._connectors.values())
        if cat_filter:
            items = [c for c in items if c.category == cat_filter]
        return sorted(items, key=lambda c: (c.category, c.connector_id))

    def discover_entrypoints(self, *, group: str = "soclens.connectors") -> int:
        """Auto-discover installed Python package plugins advertising ``soclens.connectors``."""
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
                if isinstance(instance, BaseSecurityConnector):
                    self.register(instance, replace=False)
                    loaded += 1
            except Exception as exc:
                logger.warning("Failed to load connector plugin '%s': %s", ep.name, exc)
        return loaded


DEFAULT_CONNECTOR_REGISTRY = ConnectorRegistry()


def register_connector[TConnector: BaseSecurityConnector](
    target: type[TConnector] | TConnector,
    *,
    replace: bool = False,
) -> type[TConnector] | TConnector:
    """Class decorator or function to register a ``BaseSecurityConnector`` in the global registry."""
    if isinstance(target, type):
        instance = target()
        DEFAULT_CONNECTOR_REGISTRY.register(instance, replace=replace)
        return target
    DEFAULT_CONNECTOR_REGISTRY.register(target, replace=replace)
    return target


def get_connector(connector_id: str) -> BaseSecurityConnector | None:
    return DEFAULT_CONNECTOR_REGISTRY.get(connector_id)


def list_connectors(*, category: str | None = None) -> list[BaseSecurityConnector]:
    return DEFAULT_CONNECTOR_REGISTRY.list_all(category=category)
