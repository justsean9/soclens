"""Backwards-compatible facade for ``soclens.connectors.splunk_es``."""

from __future__ import annotations

import time  # noqa: F401  # Preserved for test monkeypatching

from soclens.connectors.splunk_es import (
    _BACKFILL_NUM_RE as _BACKFILL_NUM_RE,
)
from soclens.connectors.splunk_es import (
    _BACKFILL_REL_RE as _BACKFILL_REL_RE,
)
from soclens.connectors.splunk_es import (
    _BACKFILL_SNAP_RE as _BACKFILL_SNAP_RE,
)
from soclens.connectors.splunk_es import (
    _CLOSING_SCHEMA_TTL_SECONDS as _CLOSING_SCHEMA_TTL_SECONDS,
)
from soclens.connectors.splunk_es import (
    _DETECTION_BOOL_FIELDS as _DETECTION_BOOL_FIELDS,
)
from soclens.connectors.splunk_es import (
    _DETECTION_COLLECT_COMMANDS as _DETECTION_COLLECT_COMMANDS,
)
from soclens.connectors.splunk_es import (
    _DETECTION_FIELD_ALIASES as _DETECTION_FIELD_ALIASES,
)
from soclens.connectors.splunk_es import (
    _DETECTION_FORBIDDEN_SPL_COMMANDS as _DETECTION_FORBIDDEN_SPL_COMMANDS,
)
from soclens.connectors.splunk_es import (
    _DETECTION_JSON_FIELDS as _DETECTION_JSON_FIELDS,
)
from soclens.connectors.splunk_es import (
    _DISPOSITION_LABELS as _DISPOSITION_LABELS,
)
from soclens.connectors.splunk_es import (
    _LEGACY_TO_MC_DISPOSITION as _LEGACY_TO_MC_DISPOSITION,
)
from soclens.connectors.splunk_es import (
    _MAX_BACKFILL_SECONDS as _MAX_BACKFILL_SECONDS,
)
from soclens.connectors.splunk_es import (
    _MC_TO_LEGACY_DISPOSITION as _MC_TO_LEGACY_DISPOSITION,
)
from soclens.connectors.splunk_es import (
    _STANDARD_INTERNAL_FIELDS as _STANDARD_INTERNAL_FIELDS,
)
from soclens.connectors.splunk_es import (
    MC_DISPOSITIONS,
    MC_FINDING_STATUSES,
    MC_RISK_ENTITY_TYPES,
    MC_V2_BASE_PATH,
    MC_VALID_FINDINGS_QUERY_PARAMS,
    NOTABLE_DISPOSITIONS,
    NOTABLE_STATUS_LABELS,
    NOTABLE_STATUS_MAP,
    NOTABLE_URGENCIES,
    SPLUNK_ES_APP,
    SPLUNK_TI_APP,
    THREAT_INTEL_COLLECTIONS,
    SplunkESClient,
    SplunkESError,
    compute_es_earliest_for_items,
    delete_splunk_es_saved_view,
    disposition_label,
    extract_custom_fields,
    extract_es_finding_rows,
    extract_finding_tenant,
    load_splunk_es_saved_views,
    normalize_finding,
    normalize_investigation,
    normalize_mc_disposition,
    normalize_notable_status,
    notable_status_label,
    save_splunk_es_saved_view,
    validate_backfill_window,
)
from soclens.connectors.splunk_es import (
    _apply_backfill_snap as _apply_backfill_snap,
)
from soclens.connectors.splunk_es import (
    _encode_ns_segment as _encode_ns_segment,
)
from soclens.connectors.splunk_es import (
    _escape_spl_string as _escape_spl_string,
)
from soclens.connectors.splunk_es import (
    _is_internal_or_standard_es_field as _is_internal_or_standard_es_field,
)
from soclens.connectors.splunk_es import (
    _normalize_notable_row as _normalize_notable_row,
)
from soclens.connectors.splunk_es import (
    _parse_backfill_time as _parse_backfill_time,
)
from soclens.connectors.splunk_es import (
    _parse_json_field as _parse_json_field,
)
from soclens.connectors.splunk_es import (
    _raise_for_es_response as _raise_for_es_response,
)
from soclens.connectors.splunk_es import (
    _stringify_field as _stringify_field,
)
from soclens.connectors.splunk_es import (
    _validate_detection_spl as _validate_detection_spl,
)
from soclens.connectors.splunk_es import (
    _validate_threat_collection as _validate_threat_collection,
)

__all__ = [
    "MC_DISPOSITIONS",
    "MC_FINDING_STATUSES",
    "MC_RISK_ENTITY_TYPES",
    "MC_V2_BASE_PATH",
    "MC_VALID_FINDINGS_QUERY_PARAMS",
    "NOTABLE_DISPOSITIONS",
    "NOTABLE_STATUS_LABELS",
    "NOTABLE_STATUS_MAP",
    "NOTABLE_URGENCIES",
    "SPLUNK_ES_APP",
    "SPLUNK_TI_APP",
    "THREAT_INTEL_COLLECTIONS",
    "SplunkESClient",
    "SplunkESError",
    "compute_es_earliest_for_items",
    "delete_splunk_es_saved_view",
    "disposition_label",
    "extract_custom_fields",
    "extract_es_finding_rows",
    "extract_finding_tenant",
    "load_splunk_es_saved_views",
    "normalize_finding",
    "normalize_investigation",
    "normalize_mc_disposition",
    "normalize_notable_status",
    "notable_status_label",
    "save_splunk_es_saved_view",
    "validate_backfill_window",
]
