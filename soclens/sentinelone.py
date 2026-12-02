"""Backwards-compatible facade for ``soclens.connectors.sentinelone``."""

from __future__ import annotations

import time  # noqa: F401  # Preserved for test monkeypatching

from soclens.connectors.sentinelone import (
    _FILTER_SCOPED_MUTATION_PATHS as _FILTER_SCOPED_MUTATION_PATHS,
)
from soclens.connectors.sentinelone import (
    _FILTER_SCOPED_MUTATION_PREFIXES as _FILTER_SCOPED_MUTATION_PREFIXES,
)
from soclens.connectors.sentinelone import (
    _MITIGATION_ACTION_ENDPOINT_MAP as _MITIGATION_ACTION_ENDPOINT_MAP,
)
from soclens.connectors.sentinelone import (
    _MUTATION_FILTER_SCOPE_KEYS as _MUTATION_FILTER_SCOPE_KEYS,
)
from soclens.connectors.sentinelone import (
    _READONLY_SITE_POLICY_KEYS as _READONLY_SITE_POLICY_KEYS,
)
from soclens.connectors.sentinelone import (
    _RETRYABLE_STATUS_CODES as _RETRYABLE_STATUS_CODES,
)
from soclens.connectors.sentinelone import (
    _SHA1_RE as _SHA1_RE,
)
from soclens.connectors.sentinelone import (
    _TIMESTAMP_SORT_FIELDS as _TIMESTAMP_SORT_FIELDS,
)
from soclens.connectors.sentinelone import (
    ALERT_GROUPING_MODES,
    ANALYST_VERDICTS,
    API_PREFIX,
    CLOUD_ALERT_SCOPES,
    CLOUD_ALERT_SEVERITIES,
    EXCLUSION_ACTIONS,
    EXCLUSION_DESCRIPTION_MAX_LEN,
    EXCLUSION_MODES,
    EXCLUSION_TYPES,
    INCIDENT_STATUSES,
    MAX_EXCLUSION_CLONE_RPS,
    MAX_PAGE_SIZE,
    MITIGATION_ACTIONS,
    OS_TYPES,
    PATH_EXCLUSION_TYPES,
    SITE_POLICY_SOURCES,
    SITE_SKUS,
    SITE_TYPES,
    SITE_USAGE_TYPES,
    SORT_ORDERS,
    USER_SCOPES,
    SentinelOneAuthError,
    SentinelOneClient,
    SentinelOneConfig,
    SentinelOneError,
    SentinelOneRateLimitError,
    sort_s1_records_newest_first,
)
from soclens.connectors.sentinelone import (
    _apply_sort_params as _apply_sort_params,
)
from soclens.connectors.sentinelone import (
    _assert_safe_mutation_body as _assert_safe_mutation_body,
)
from soclens.connectors.sentinelone import (
    _csv_param as _csv_param,
)
from soclens.connectors.sentinelone import (
    _extract_error_details as _extract_error_details,
)
from soclens.connectors.sentinelone import (
    _extract_record_timestamp as _extract_record_timestamp,
)
from soclens.connectors.sentinelone import (
    _format_cloned_description as _format_cloned_description,
)
from soclens.connectors.sentinelone import (
    _has_nonempty_id_items as _has_nonempty_id_items,
)
from soclens.connectors.sentinelone import (
    _normalize_agent_tags as _normalize_agent_tags,
)
from soclens.connectors.sentinelone import (
    _normalize_exclusion_dedup_key as _normalize_exclusion_dedup_key,
)
from soclens.connectors.sentinelone import (
    _normalize_id_list as _normalize_id_list,
)
from soclens.connectors.sentinelone import (
    _parse_retry_after as _parse_retry_after,
)
from soclens.connectors.sentinelone import (
    _RatePacer as _RatePacer,
)
from soclens.connectors.sentinelone import (
    _sanitize_scope_roles as _sanitize_scope_roles,
)
from soclens.connectors.sentinelone import (
    _strip_readonly_policy_keys as _strip_readonly_policy_keys,
)

__all__ = [
    "ALERT_GROUPING_MODES",
    "ANALYST_VERDICTS",
    "API_PREFIX",
    "CLOUD_ALERT_SCOPES",
    "CLOUD_ALERT_SEVERITIES",
    "EXCLUSION_ACTIONS",
    "EXCLUSION_DESCRIPTION_MAX_LEN",
    "EXCLUSION_MODES",
    "EXCLUSION_TYPES",
    "INCIDENT_STATUSES",
    "MAX_EXCLUSION_CLONE_RPS",
    "MAX_PAGE_SIZE",
    "MITIGATION_ACTIONS",
    "OS_TYPES",
    "PATH_EXCLUSION_TYPES",
    "SITE_POLICY_SOURCES",
    "SITE_SKUS",
    "SITE_TYPES",
    "SITE_USAGE_TYPES",
    "SORT_ORDERS",
    "SentinelOneAuthError",
    "SentinelOneClient",
    "SentinelOneConfig",
    "SentinelOneError",
    "SentinelOneRateLimitError",
    "USER_SCOPES",
    "sort_s1_records_newest_first",
]
