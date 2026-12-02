"""Copy-paste starter template for integrating a new EDR or SIEM into SOCLens.

Drop a module like ``soclens/integrations/crowdstrike_falcon.py`` (or install an external
package advertising ``[project.entry-points."soclens.connectors"]``) and import it once.
Settings, encrypted storage, AI read-only tools, ``/api/integrations``, and ``soclens doctor``
all wire up automatically.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from soclens.agent.tools import ReadOnlyToolSpec
from soclens.core_config.config import get_effective_setting
from soclens.core_config.settings import SettingSpec
from soclens.integrations.base import (
    BaseSecurityConnector,
    CloseoutFieldOption,
    ConnectorCategory,
    ConnectorCloseoutSchema,
    NormalizedQueueFinding,
)


class ExampleEDRConnector(BaseSecurityConnector):
    """Reference skeleton showing how a new EDR/SIEM connector plugs into SOCLens.

    Not registered by default; subclass or decorate with ``@register_connector`` to activate.
    """

    connector_id = "example_edr"
    display_name = "Example EDR Platform"
    category: ConnectorCategory = "edr"
    source_group = "example_edr"
    cache_sources = ("example_edr_alerts_24h",)
    policy_source_category = "example_edr"
    supports_multi_instance = False
    description = "Reference template demonstrating single-file EDR/SIEM integration."

    def setting_specs(self) -> Sequence[SettingSpec]:
        return (
            SettingSpec(
                key="example_edr_base_url",
                category="example_edr",
                label="Example EDR API URL",
                env_vars=("EXAMPLE_EDR_BASE_URL",),
                value_type="url",
                description="Base URL for the Example EDR REST API.",
            ),
            SettingSpec(
                key="example_edr_api_token",
                category="example_edr",
                label="Example EDR API Token",
                env_vars=("EXAMPLE_EDR_API_TOKEN",),
                secret=True,
                description="Read/case-management API token stored encrypted at rest.",
            ),
        )

    def closeout_schema(self) -> ConnectorCloseoutSchema:
        return ConnectorCloseoutSchema(
            statuses=(
                CloseoutFieldOption("new", "New"),
                CloseoutFieldOption("in_progress", "In Progress"),
                CloseoutFieldOption("closed", "Closed", closes_finding=True),
            ),
            verdicts=(
                CloseoutFieldOption("true_positive", "True Positive", closes_finding=True),
                CloseoutFieldOption("false_positive", "False Positive", closes_finding=True),
            ),
        )

    def is_configured(self, settings: Mapping[str, Any] | None = None) -> bool:
        if settings is not None:
            return bool(
                str(settings.get("example_edr_base_url") or "").strip()
                and str(settings.get("example_edr_api_token") or "").strip()
            )
        return bool(
            get_effective_setting("example_edr_base_url")
            and get_effective_setting("example_edr_api_token")
        )

    def fetch_findings(
        self,
        *,
        timeframe: str = "last_24h",
        limit: int = 100,
        instance_id: str = "primary",
    ) -> list[NormalizedQueueFinding]:
        return []

    def readonly_tools(
        self,
        client_factory: Callable[[], Any] | None = None,
    ) -> Sequence[ReadOnlyToolSpec]:
        def _list_detections(args: dict[str, Any]) -> dict[str, Any]:
            max_rows = max(1, min(100, int(args.get("limit", 25))))
            return {"connector": self.connector_id, "limit": max_rows, "items": []}

        return (
            ReadOnlyToolSpec(
                name="example_edr_list_detections",
                source_category=self.policy_source_category,
                description="List recent endpoint detections from Example EDR (read-only).",
                parameters_schema={
                    "type": "object",
                    "properties": {
                        "limit": {"type": "integer", "description": "Max rows (1-100)."},
                    },
                },
                handler=_list_detections,
            ),
        )
