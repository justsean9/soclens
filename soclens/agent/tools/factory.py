"""Factory for building the default ReadOnlyToolRegistry with all SOC tools."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from soclens.agent.tools.builtin_local_db import register_local_db_tools
from soclens.agent.tools.builtin_rf_osint import register_rf_osint_tools
from soclens.agent.tools.builtin_s1 import register_s1_tools
from soclens.agent.tools.builtin_splunk import register_splunk_tools
from soclens.agent.tools.registry import (
    ReadOnlyToolRegistry,
    _default_osint_factory,
    _default_rf_factory,
    _default_s1_factory,
    _default_splunk_es_factory,
    _default_splunk_factory,
    _is_rf_configured,
    _is_s1_configured,
    _resolve_client,
)
from soclens.connectors.osint import OSINTClient
from soclens.connectors.recorded_future import RecordedFutureClient
from soclens.connectors.sentinelone import SentinelOneClient
from soclens.connectors.splunk import SplunkClient
from soclens.connectors.splunk_es import SplunkESClient
from soclens.intel_engines.research import research_target

type ClientOrFactory[TClient] = TClient | Callable[[], TClient | None] | None

def build_default_readonly_registry(
    *,
    rf_client: ClientOrFactory[RecordedFutureClient] = None,
    s1_client: ClientOrFactory[SentinelOneClient] = None,
    splunk_client: ClientOrFactory[SplunkClient] = None,
    splunk_es_client: ClientOrFactory[SplunkESClient] = None,
    osint_client: ClientOrFactory[OSINTClient] = None,
    research_fn: Callable[..., Any] | None = None,
    storage: Any | Callable[[], Any | None] | None = None,
    learning_manager: Any | Callable[[], Any | None] | None = None,
    is_mock_isolated: Callable[[], bool] | bool = False,
    mock_local_alerts_fn: Callable[..., list[dict[str, Any]]] | None = None,
    mock_local_iocs_fn: Callable[..., list[dict[str, Any]]] | None = None,
) -> ReadOnlyToolRegistry:
    """Build the default ReadOnlyToolRegistry with all 32 allowlisted SOC tools."""
    registry = ReadOnlyToolRegistry()
    active_research_fn = research_fn if research_fn is not None else research_target

    def get_storage() -> Any | None:
        if storage is None:
            return None
        if hasattr(storage, "_mock_return_value"):
            return storage
        if callable(storage):
            try:
                return storage()
            except Exception:
                return None
        return storage

    _fallback_learning_mgr: Any = None

    def get_learning_manager() -> Any | None:
        nonlocal _fallback_learning_mgr
        if learning_manager is not None:
            if hasattr(learning_manager, "_mock_return_value"):
                return learning_manager
            if callable(learning_manager):
                try:
                    return learning_manager()
                except Exception:
                    return None
            return learning_manager
        stor = get_storage()
        if stor is not None and callable(getattr(stor, "search_learnings", None)):
            if _fallback_learning_mgr is None:
                from soclens.agent.learning import SOCLearningManager

                _fallback_learning_mgr = SOCLearningManager(storage=stor)
            return _fallback_learning_mgr
        return None

    def get_splunk() -> SplunkClient | None:
        return _resolve_client(splunk_client, _default_splunk_factory)

    def get_splunk_es() -> SplunkESClient | None:
        return _resolve_client(splunk_es_client, _default_splunk_es_factory)

    def get_s1() -> SentinelOneClient | None:
        client = _resolve_client(s1_client, _default_s1_factory)
        return client if _is_s1_configured(client) else None

    def get_rf() -> RecordedFutureClient | None:
        client = _resolve_client(rf_client, _default_rf_factory)
        return client if _is_rf_configured(client) else None

    def get_osint() -> OSINTClient | None:
        return _resolve_client(osint_client, _default_osint_factory)


    register_splunk_tools(registry, get_splunk=get_splunk, get_splunk_es=get_splunk_es)
    register_s1_tools(registry, get_s1=get_s1, get_storage=get_storage, get_splunk_es=get_splunk_es)
    register_rf_osint_tools(
        registry,
        get_rf=get_rf,
        get_osint=get_osint,
        active_research_fn=active_research_fn,
    )
    register_local_db_tools(
        registry,
        get_storage=get_storage,
        get_learning_manager=get_learning_manager,
        is_mock_isolated=is_mock_isolated,
        mock_local_alerts_fn=mock_local_alerts_fn,
        mock_local_iocs_fn=mock_local_iocs_fn,
    )

    try:
        from soclens.integrations.registry import list_connectors

        for connector in list_connectors():
            for tool_spec in connector.readonly_tools():
                if tool_spec.name not in registry._tools:
                    registry.register(tool_spec)
    except Exception:
        pass

    return registry

