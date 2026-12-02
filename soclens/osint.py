"""Backwards-compatible facade for ``soclens.connectors.osint``."""

from __future__ import annotations

from soclens.connectors.osint import (
    _ASN_NUM_RE as _ASN_NUM_RE,
)
from soclens.connectors.osint import (
    _CVE_RE as _CVE_RE,
)
from soclens.connectors.osint import (
    _DNS_RCODE_NAMES as _DNS_RCODE_NAMES,
)
from soclens.connectors.osint import (
    _DNS_TYPE_NUM_TO_NAME as _DNS_TYPE_NUM_TO_NAME,
)
from soclens.connectors.osint import (
    _HEX_HASH_RE as _HEX_HASH_RE,
)
from soclens.connectors.osint import (
    _TWO_LEVEL_PUBLIC_SUFFIXES as _TWO_LEVEL_PUBLIC_SUFFIXES,
)
from soclens.connectors.osint import (
    _USER_AGENT as _USER_AGENT,
)
from soclens.connectors.osint import (
    _WELL_KNOWN_PORTS as _WELL_KNOWN_PORTS,
)
from soclens.connectors.osint import (
    OSINT_MODULES,
    OSINT_NO_KEY_MODULES,
    OSINT_SOURCE_ALIASES,
    OSINT_SOURCE_CATALOG,
    OSINT_SOURCES_BY_KEY,
    OSINTClient,
    OSINTSectionOutcome,
    OSINTSourceSpec,
    extract_registrable_domain,
    is_public_ip,
    resolve_osint_source_key,
)
from soclens.connectors.osint import (
    _as_dict as _as_dict,
)
from soclens.connectors.osint import (
    _collect_rdap_entities as _collect_rdap_entities,
)
from soclens.connectors.osint import (
    _format_wayback_ts as _format_wayback_ts,
)
from soclens.connectors.osint import (
    _parse_iso_datetime as _parse_iso_datetime,
)
from soclens.connectors.osint import (
    _parse_vcard as _parse_vcard,
)

__all__ = [
    "OSINTClient",
    "OSINTSectionOutcome",
    "OSINTSourceSpec",
    "OSINT_MODULES",
    "OSINT_NO_KEY_MODULES",
    "OSINT_SOURCES_BY_KEY",
    "OSINT_SOURCE_ALIASES",
    "OSINT_SOURCE_CATALOG",
    "extract_registrable_domain",
    "is_public_ip",
    "resolve_osint_source_key",
]
