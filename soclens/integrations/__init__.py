"""Pluggable SOC connector framework for SIEM, EDR, Threat Intelligence, and SOAR tools."""

from __future__ import annotations

from soclens.integrations import builtins as _builtins  # noqa: F401
from soclens.integrations.base import (
     VALID_CONNECTOR_CATEGORIES,
    BaseSecurityConnector,
    CloseoutFieldOption,
    ConnectorCategory,
    ConnectorCloseoutSchema,
    ConnectorHealthStatus,
    NormalizedQueueFinding,
)
from soclens.integrations.builtins import (
    RecordedFutureConnector,
    SentinelOneConnector,
    SplunkESConnector,
)
from soclens.integrations.registry import (
    DEFAULT_CONNECTOR_REGISTRY,
    ConnectorRegistry,
    get_connector,
    list_connectors,
    register_connector,
)

__all__ = [
    "BaseSecurityConnector",
    "CloseoutFieldOption",
    "ConnectorCategory",
    "ConnectorCloseoutSchema",
    "ConnectorHealthStatus",
    "ConnectorRegistry",
    "DEFAULT_CONNECTOR_REGISTRY",
    "NormalizedQueueFinding",
    "RecordedFutureConnector",
    "SentinelOneConnector",
    "SplunkESConnector",
    "VALID_CONNECTOR_CATEGORIES",
    "get_connector",
    "list_connectors",
    "register_connector",
]
