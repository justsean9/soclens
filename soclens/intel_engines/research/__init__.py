"""Cross-API threat research, target resolution, pivots, and reporting subpackage."""

from __future__ import annotations

from soclens.connectors.osint import (
    OSINT_MODULES as OSINT_MODULES,
)
from soclens.connectors.osint import (
    OSINTClient as OSINTClient,
)
from soclens.intel_engines.research.models_constants import (
    _ASN_RE as _ASN_RE,
)
from soclens.intel_engines.research.models_constants import (
    _CVE_RE as _CVE_RE,
)
from soclens.intel_engines.research.models_constants import (
    _DEFAULT_EXTENSIONS as _DEFAULT_EXTENSIONS,
)
from soclens.intel_engines.research.models_constants import (
    _DEFAULT_MODULES as _DEFAULT_MODULES,
)
from soclens.intel_engines.research.models_constants import (
    _DOMAIN_RE as _DOMAIN_RE,
)
from soclens.intel_engines.research.models_constants import (
    _EMAIL_RE as _EMAIL_RE,
)
from soclens.intel_engines.research.models_constants import (
    _HEX_HASH_RE as _HEX_HASH_RE,
)
from soclens.intel_engines.research.models_constants import (
    _MITRE_RE as _MITRE_RE,
)
from soclens.intel_engines.research.models_constants import (
    _RF_TYPE_TO_PIVOT_KIND as _RF_TYPE_TO_PIVOT_KIND,
)
from soclens.intel_engines.research.models_constants import (
    _RF_TYPE_TO_V2_TYPE as _RF_TYPE_TO_V2_TYPE,
)
from soclens.intel_engines.research.models_constants import (
    _SECTION_TITLES as _SECTION_TITLES,
)
from soclens.intel_engines.research.models_constants import (
    _V2_FALLBACK_FIELDS as _V2_FALLBACK_FIELDS,
)
from soclens.intel_engines.research.models_constants import (
    _V2_RICH_FIELDS as _V2_RICH_FIELDS,
)
from soclens.intel_engines.research.models_constants import (
    ALL_RESEARCH_MODULES as ALL_RESEARCH_MODULES,
)
from soclens.intel_engines.research.models_constants import (
    RESEARCH_MODULES as RESEARCH_MODULES,
)
from soclens.intel_engines.research.models_constants import (
    ResearchDossier as ResearchDossier,
)
from soclens.intel_engines.research.models_constants import (
    ResearchPivot as ResearchPivot,
)
from soclens.intel_engines.research.models_constants import (
    ResearchSectionResult as ResearchSectionResult,
)
from soclens.intel_engines.research.models_constants import (
    ResolvedTarget as ResolvedTarget,
)
from soclens.intel_engines.research.orchestrator import (
    _MODULE_CAPABILITY_MAP as _MODULE_CAPABILITY_MAP,
)
from soclens.intel_engines.research.orchestrator import (
    _PROBE_HOST_CAPABILITY_MAP as _PROBE_HOST_CAPABILITY_MAP,
)
from soclens.intel_engines.research.orchestrator import (
    _classify_probe_capability as _classify_probe_capability,
)
from soclens.intel_engines.research.orchestrator import (
    _client_capability_fp as _client_capability_fp,
)
from soclens.intel_engines.research.orchestrator import (
    probe_api_capabilities as probe_api_capabilities,
)
from soclens.intel_engines.research.orchestrator import (
    research_target as research_target,
)
from soclens.intel_engines.research.pivots_verdict import (
    _deduplicate_pivots as _deduplicate_pivots,
)
from soclens.intel_engines.research.pivots_verdict import (
    _extract_links_pivots as _extract_links_pivots,
)
from soclens.intel_engines.research.pivots_verdict import (
    _extract_note_pivots as _extract_note_pivots,
)
from soclens.intel_engines.research.pivots_verdict import (
    _extract_v2_pivots as _extract_v2_pivots,
)
from soclens.intel_engines.research.pivots_verdict import (
    _osint_outcome_to_section as _osint_outcome_to_section,
)
from soclens.intel_engines.research.pivots_verdict import (
    _safe_run_section as _safe_run_section,
)
from soclens.intel_engines.research.pivots_verdict import (
    _skipped_section as _skipped_section,
)
from soclens.intel_engines.research.pivots_verdict import (
    compute_unified_verdict as compute_unified_verdict,
)
from soclens.intel_engines.research.renderers import (
    export_dossier_json as export_dossier_json,
)
from soclens.intel_engines.research.renderers import (
    export_dossier_markdown as export_dossier_markdown,
)
from soclens.intel_engines.research.renderers import (
    render_dossier_markdown as render_dossier_markdown,
)
from soclens.intel_engines.research.target_resolution import (
    _infer_pivot_kind as _infer_pivot_kind,
)
from soclens.intel_engines.research.target_resolution import (
    _pick_best_candidate as _pick_best_candidate,
)
from soclens.intel_engines.research.target_resolution import (
    _strip_prefix as _strip_prefix,
)
from soclens.intel_engines.research.target_resolution import (
    classify_research_target as classify_research_target,
)
from soclens.intel_engines.research.target_resolution import (
    resolve_research_target as resolve_research_target,
)
