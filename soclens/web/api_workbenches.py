"""Analyst workbench API routes facade aggregating modular domain route handlers."""

from __future__ import annotations

from starlette.routing import Route

from soclens.web.workbenches.common import _extract_rf_org_name
from soclens.web.workbenches.queue_helpers import (
    _merge_rf_playbook_detail_into_item,
    _merge_rf_v3_detail_into_item,
)
from soclens.web.workbenches.queue_mutations import (
    queue_assign_self_endpoint,
    queue_hydrate_notes_endpoint,
    queue_live_refresh_endpoint,
    queue_note_endpoint,
)
from soclens.web.workbenches.queue_read import (
    local_iocs_endpoint,
    queue_detail_endpoint,
    queue_endpoint,
)
from soclens.web.workbenches.recorded_future import (
    rf_alerts_close_endpoint,
    rf_alerts_endpoint,
    rf_lookup_endpoint,
)
from soclens.web.workbenches.sentinelone import (
    s1_action_endpoint,
    s1_agents_endpoint,
    s1_site_mappings_automap_endpoint,
    s1_site_mappings_endpoint,
    s1_subview_endpoint,
    s1_threats_endpoint,
)
from soclens.web.workbenches.splunk_research import (
    research_run_endpoint,
    research_sources_endpoint,
    splunk_es_action_endpoint,
    splunk_es_closing_schema_endpoint,
    splunk_es_notables_endpoint,
    splunk_metadata_endpoint,
    splunk_search_endpoint,
)

WORKBENCH_ROUTES: list[Route] = [
    Route("/api/queue", queue_endpoint, methods=["GET"]),
    Route("/api/queue/detail", queue_detail_endpoint, methods=["GET"]),
    Route("/api/queue/note", queue_note_endpoint, methods=["POST"]),
    Route("/api/queue/assign-self", queue_assign_self_endpoint, methods=["POST"]),
    Route("/api/queue/notes/sync", queue_hydrate_notes_endpoint, methods=["POST"]),
    Route("/api/queue/live-refresh", queue_live_refresh_endpoint, methods=["GET", "POST"]),
    Route("/api/research/sources", research_sources_endpoint, methods=["GET"]),
    Route("/api/research", research_run_endpoint, methods=["POST"]),
    Route("/api/research/run", research_run_endpoint, methods=["POST"]),
    Route("/api/splunk/search", splunk_search_endpoint, methods=["POST"]),
    Route("/api/splunk/{kind:str}", splunk_metadata_endpoint, methods=["GET"]),
    Route("/api/splunk-es/notables", splunk_es_notables_endpoint, methods=["GET", "POST"]),
    Route("/api/splunk-es/closing-schema", splunk_es_closing_schema_endpoint, methods=["GET"]),
    Route("/api/splunk-es/{action:str}", splunk_es_action_endpoint, methods=["POST"]),
    Route("/api/sentinelone/threats", s1_threats_endpoint, methods=["GET"]),
    Route("/api/sentinelone/agents", s1_agents_endpoint, methods=["GET"]),
    Route("/api/sentinelone/action", s1_action_endpoint, methods=["POST"]),
    Route("/api/sentinelone/site-mappings", s1_site_mappings_endpoint, methods=["GET", "POST", "DELETE"]),
    Route("/api/sentinelone/site-mappings/auto-map", s1_site_mappings_automap_endpoint, methods=["POST"]),
    Route("/api/sentinelone/{view:str}", s1_subview_endpoint, methods=["GET"]),
    Route("/api/rf/alerts", rf_alerts_endpoint, methods=["GET"]),
    Route("/api/rf/alerts/close", rf_alerts_close_endpoint, methods=["POST"]),
    Route("/api/rf/lookup", rf_lookup_endpoint, methods=["POST"]),
    Route("/api/local/iocs", local_iocs_endpoint, methods=["GET"]),
]

__all__ = [
    "WORKBENCH_ROUTES",
    "_extract_rf_org_name",
    "_merge_rf_playbook_detail_into_item",
    "_merge_rf_v3_detail_into_item",
]
