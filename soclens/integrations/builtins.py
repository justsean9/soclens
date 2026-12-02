"""Built-in SOCLens connectors wrapping Splunk ES, SentinelOne, and Recorded Future."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from soclens.agent.policy import (
    SOURCE_CATEGORY_RF,
    SOURCE_CATEGORY_S1,
    SOURCE_CATEGORY_SPLUNK_ES,
)
from soclens.core_config.config import (
    get_rf_token,
    get_sentinelone_instances,
    get_splunk_instances,
)
from soclens.core_config.settings import SETTING_SPECS
from soclens.events import (
    CACHE_SOURCE_ES,
    CACHE_SOURCE_RF,
    CACHE_SOURCE_RF_PLAYBOOK,
    CACHE_SOURCE_S1,
)
from soclens.integrations.base import (
    BaseSecurityConnector,
    CloseoutFieldOption,
    ConnectorCategory,
    ConnectorCloseoutSchema,
)
from soclens.integrations.registry import register_connector


@register_connector
class SplunkESConnector(BaseSecurityConnector):
    """Built-in SIEM connector for Splunk Core & Splunk Enterprise Security (Mission Control v2 + 7.x)."""

    connector_id = "splunk_es"
    display_name = "Splunk Enterprise Security"
    category: ConnectorCategory = "siem"
    source_group = "splunk_es"
    cache_sources = (CACHE_SOURCE_ES,)
    policy_source_category = SOURCE_CATEGORY_SPLUNK_ES
    supports_multi_instance = True
    description = "Splunk Enterprise Security notables/findings, SPL search, RBA risk events, and KVStore notes."

    def setting_specs(self):
        return tuple(s for s in SETTING_SPECS if s.category == "splunk")

    def closeout_schema(self) -> ConnectorCloseoutSchema:
        return ConnectorCloseoutSchema(
            statuses=(
                CloseoutFieldOption("1", "New"),
                CloseoutFieldOption("2", "In Progress"),
                CloseoutFieldOption("3", "Pending"),
                CloseoutFieldOption("4", "Resolved", closes_finding=True),
                CloseoutFieldOption("5", "Closed", closes_finding=True),
            ),
            verdicts=(
                CloseoutFieldOption("disposition:6", "Undetermined"),
                CloseoutFieldOption("disposition:1", "True Positive - Suspicious Activity", closes_finding=True),
                CloseoutFieldOption("disposition:2", "Benign Positive - Suspicious But Expected", closes_finding=True),
                CloseoutFieldOption("disposition:3", "False Positive - Incorrect Analytic Logic", closes_finding=True),
                CloseoutFieldOption("disposition:4", "False Positive - Inaccurate Data", closes_finding=True),
            ),
        )

    def is_configured(self, settings: Mapping[str, Any] | None = None) -> bool:
        if settings is not None:
            host = str(settings.get("splunk_host") or "").strip()
            has_cred = bool(
                str(settings.get("splunk_token") or "").strip()
                or (
                    str(settings.get("splunk_username") or "").strip()
                    and str(settings.get("splunk_password") or "").strip()
                )
            )
            return bool(host and has_cred)
        try:
            return len(get_splunk_instances()) > 0
        except Exception:
            return False

    def build_client(self, *, instance_id: str = "primary", **kwargs: Any) -> Any:
        from soclens.connectors.splunk_es import SplunkESClient

        return SplunkESClient(**kwargs)


@register_connector
class SentinelOneConnector(BaseSecurityConnector):
    """Built-in EDR connector for SentinelOne Singularity (Threats, Cloud Alerts & Deep Visibility)."""

    connector_id = "sentinelone"
    display_name = "SentinelOne Singularity"
    category: ConnectorCategory = "edr"
    source_group = "sentinelone"
    cache_sources = (CACHE_SOURCE_S1,)
    policy_source_category = SOURCE_CATEGORY_S1
    supports_multi_instance = True
    description = "SentinelOne endpoint threats, cloud funnel alerts, Deep Visibility telemetry, and case closeout."

    def setting_specs(self):
        return tuple(s for s in SETTING_SPECS if s.category == "sentinelone")

    def closeout_schema(self) -> ConnectorCloseoutSchema:
        return ConnectorCloseoutSchema(
            statuses=(
                CloseoutFieldOption("unresolved", "Unresolved"),
                CloseoutFieldOption("in_progress", "In Progress"),
                CloseoutFieldOption("resolved", "Resolved", closes_finding=True),
            ),
            verdicts=(
                CloseoutFieldOption("undefined", "Undefined"),
                CloseoutFieldOption("suspicious", "Suspicious"),
                CloseoutFieldOption("true_positive", "True Positive", closes_finding=True),
                CloseoutFieldOption("false_positive", "False Positive", closes_finding=True),
            ),
        )

    def is_configured(self, settings: Mapping[str, Any] | None = None) -> bool:
        if settings is not None:
            return bool(
                str(settings.get("s1_console_url") or "").strip()
                and str(settings.get("s1_api_token") or "").strip()
            )
        try:
            return len(get_sentinelone_instances()) > 0
        except Exception:
            return False

    def build_client(self, *, instance_id: str = "primary", **kwargs: Any) -> Any:
        from soclens.connectors.sentinelone import SentinelOneClient

        return SentinelOneClient(**kwargs)


@register_connector
class RecordedFutureConnector(BaseSecurityConnector):
    """Built-in Threat Intelligence connector for Recorded Future Core, Playbook Alerts, Sandbox & ASI."""

    connector_id = "recorded_future"
    display_name = "Recorded Future"
    category: ConnectorCategory = "threat_intel"
    source_group = "recorded_future"
    cache_sources = (CACHE_SOURCE_RF, CACHE_SOURCE_RF_PLAYBOOK)
    policy_source_category = SOURCE_CATEGORY_RF
    supports_multi_instance = True
    description = "Recorded Future Classic & Playbook alerts, entity enrichment, watchlists, and Analyst Notes."

    def setting_specs(self):
        return tuple(s for s in SETTING_SPECS if s.category == "recorded_future")

    def closeout_schema(self) -> ConnectorCloseoutSchema:
        return ConnectorCloseoutSchema(
            statuses=(
                CloseoutFieldOption("New", "New"),
                CloseoutFieldOption("InProgress", "In Progress"),
                CloseoutFieldOption("Pending", "Pending"),
                CloseoutFieldOption("Resolved", "Resolved", closes_finding=True),
                CloseoutFieldOption("Dismissed", "Dismissed", closes_finding=True),
            ),
        )

    def is_configured(self, settings: Mapping[str, Any] | None = None) -> bool:
        if settings is not None:
            return bool(str(settings.get("rf_api_token") or "").strip())
        try:
            return bool(get_rf_token(required=False))
        except Exception:
            return False

    def build_client(self, *, instance_id: str = "primary", **kwargs: Any) -> Any:
        from soclens.connectors.recorded_future import RecordedFutureClient

        return RecordedFutureClient(**kwargs)
