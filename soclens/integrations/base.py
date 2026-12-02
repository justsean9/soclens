"""Base protocols, normalized alert schemas, and contracts for pluggable SOC connectors."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from soclens.agent.tools import ReadOnlyToolSpec
from soclens.core_config.settings import SettingSpec

ConnectorCategory = Literal["siem", "edr", "threat_intel", "soar", "ticketing", "custom"]

VALID_CONNECTOR_CATEGORIES: frozenset[str] = frozenset(
    {"siem", "edr", "threat_intel", "soar", "ticketing", "custom"}
)


@dataclass(frozen=True)
class CloseoutFieldOption:
    """Single selectable status, verdict, or disposition choice for a connector closeout modal."""

    value: str
    label: str
    closes_finding: bool = False


@dataclass(frozen=True)
class ConnectorCloseoutSchema:
    """Declarative closeout/update schema allowing the Queue UI to render any EDR/SIEM modal."""

    statuses: tuple[CloseoutFieldOption, ...] = ()
    verdicts: tuple[CloseoutFieldOption, ...] = ()
    supports_notes: bool = True
    supports_assign_self: bool = True
    requires_note_on_close: bool = True
    extra_fields: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "statuses": [
                {"value": s.value, "label": s.label, "closes_finding": s.closes_finding}
                for s in self.statuses
            ],
            "verdicts": [
                {"value": v.value, "label": v.label, "closes_finding": v.closes_finding}
                for v in self.verdicts
            ],
            "supports_notes": self.supports_notes,
            "supports_assign_self": self.supports_assign_self,
            "requires_note_on_close": self.requires_note_on_close,
            "extra_fields": [dict(f) for f in self.extra_fields],
        }


@dataclass(frozen=True)
class NormalizedQueueFinding:
    """Canonical vendor-neutral queue row produced by any ``BaseSecurityConnector``."""

    connector_id: str
    source_kind: str
    source_group: str
    native_id: str
    title: str
    severity: str = "Medium"
    status: str = "New"
    verdict: str = ""
    assignee: str = ""
    tenant: str = "default"
    timestamp: str = ""
    instance_id: str = "primary"
    instance_label: str = "Primary"
    notes_count: int = 0
    latest_note: str = ""
    entities: tuple[str, ...] = ()
    raw: dict[str, Any] = field(default_factory=dict)

    def to_queue_row(self) -> dict[str, Any]:
        event_key = f"{self.source_kind}:{self.tenant}:{self.native_id}"
        return {
            "event_key": event_key,
            "connector_id": self.connector_id,
            "source_kind": self.source_kind,
            "source_group": self.source_group,
            "native_id": self.native_id,
            "title": self.title,
            "severity": self.severity,
            "status": self.status,
            "verdict": self.verdict,
            "ai_verdict": "",
            "assignee": self.assignee,
            "tenant": self.tenant,
            "timestamp": self.timestamp,
            "instance_id": self.instance_id,
            "instance_label": self.instance_label,
            "notes_count": self.notes_count,
            "latest_note": self.latest_note,
            "entities": list(self.entities),
            "raw": dict(self.raw),
        }


@dataclass(frozen=True)
class ConnectorHealthStatus:
    """Structured health/readiness result returned by ``connector.health_check()``."""

    connector_id: str
    configured: bool
    ok: bool
    detail: str
    latency_ms: float | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "connector_id": self.connector_id,
            "configured": self.configured,
            "ok": self.ok,
            "detail": self.detail,
        }
        if self.latency_ms is not None:
            out["latency_ms"] = round(self.latency_ms, 2)
        if self.metadata:
            out["metadata"] = dict(self.metadata)
        return out


class BaseSecurityConnector(ABC):
    """Abstract base class for pluggable SIEM, EDR, Threat Intel, and SOAR connectors.

    To integrate a new security tool (e.g., CrowdStrike Falcon, Microsoft Defender XDR,
    Elastic Security, Chronicle, or QRadar):
    1. Subclass ``BaseSecurityConnector`` and set ``connector_id``, ``display_name``, and ``category``.
    2. Declare ``setting_specs()`` for automatic encrypted settings, env var aliases, and UI fields.
    3. Implement ``is_configured()``, ``build_client()``, and ``fetch_findings()``.
    4. Optionally implement ``readonly_tools()`` to expose read-only investigation tools to AI agents,
       and ``closeout_schema()`` / ``close_finding()`` for Unified Queue triage & closeout.
    5. Decorate the class with ``@register_connector`` (or register via ``soclens.connectors`` entry point).
    """

    connector_id: str = ""
    display_name: str = ""
    category: ConnectorCategory = "custom"
    source_group: str = ""
    cache_sources: tuple[str, ...] = ()
    policy_source_category: str = ""
    supports_multi_instance: bool = False
    description: str = ""

    def setting_specs(self) -> Sequence[SettingSpec]:
        """Return ``SettingSpec`` entries to register into ``soclens.core_config.settings``."""
        return ()

    def closeout_schema(self) -> ConnectorCloseoutSchema:
        """Return declarative statuses/verdicts for the Queue closeout modal."""
        return ConnectorCloseoutSchema()

    @abstractmethod
    def is_configured(self, settings: Mapping[str, Any] | None = None) -> bool:
        """Return True when minimum credentials/endpoints are configured."""

    def build_client(self, *, instance_id: str = "primary", **kwargs: Any) -> Any:
        """Instantiate the underlying API client for ``instance_id``."""
        return None

    def fetch_findings(
        self,
        *,
        timeframe: str = "last_24h",
        limit: int = 100,
        instance_id: str = "primary",
    ) -> list[NormalizedQueueFinding]:
        """Fetch and normalize queue findings for the Unified Queue."""
        return []

    def fetch_finding_detail(
        self,
        native_id: str,
        *,
        instance_id: str = "primary",
    ) -> dict[str, Any]:
        """Fetch full finding detail and normalized notes for Queue inspection."""
        return {"native_id": native_id, "connector_id": self.connector_id}

    def add_note(
        self,
        native_id: str,
        note: str,
        *,
        title: str = "",
        instance_id: str = "primary",
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Append an analyst note/comment to an upstream finding."""
        raise NotImplementedError(f"Connector '{self.connector_id}' does not implement add_note().")

    def assign_finding(
        self,
        native_id: str,
        assignee: str,
        *,
        instance_id: str = "primary",
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Assign an upstream finding to ``assignee``."""
        raise NotImplementedError(f"Connector '{self.connector_id}' does not implement assign_finding().")

    def close_finding(
        self,
        native_id: str,
        *,
        status: str,
        verdict: str = "",
        note: str = "",
        extra: Mapping[str, Any] | None = None,
        instance_id: str = "primary",
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Update status/verdict/note on an upstream finding."""
        raise NotImplementedError(f"Connector '{self.connector_id}' does not implement close_finding().")

    def readonly_tools(
        self,
        client_factory: Callable[[], Any] | None = None,
    ) -> Sequence[ReadOnlyToolSpec]:
        """Return read-only ``ReadOnlyToolSpec`` tools exposed to the AI orchestrator."""
        return ()

    def health_check(self) -> ConnectorHealthStatus:
        """Perform a lightweight configuration or connectivity readiness check."""
        configured = self.is_configured()
        return ConnectorHealthStatus(
            connector_id=self.connector_id,
            configured=configured,
            ok=configured,
            detail="configured" if configured else "not configured",
        )

    def metadata_dict(self) -> dict[str, Any]:
        """Return serializable connector descriptor for ``/api/integrations`` and UI discovery."""
        return {
            "connector_id": self.connector_id,
            "display_name": self.display_name or self.connector_id,
            "category": self.category,
            "source_group": self.source_group or self.connector_id,
            "cache_sources": list(self.cache_sources),
            "policy_source_category": self.policy_source_category or self.connector_id,
            "supports_multi_instance": self.supports_multi_instance,
            "description": self.description,
            "configured": self.is_configured(),
            "setting_keys": [spec.key for spec in self.setting_specs()],
            "closeout_schema": self.closeout_schema().to_dict(),
        }
