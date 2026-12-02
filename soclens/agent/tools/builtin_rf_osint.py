"""Built-in read-only Recorded Future, Watchlist, and OSINT tools."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from soclens.agent.policy import (
    SOURCE_CATEGORY_OSINT,
    SOURCE_CATEGORY_RF,
)
from soclens.agent.tools.registry import (
    ReadOnlyToolRegistry,
    ReadOnlyToolSpec,
    _infer_rf_v2_entity_type,
    _opt_bool,
    _opt_int,
    _opt_str,
    _opt_str_list,
    _opt_str_list_or_str,
    _require_str_arg,
    _to_json_safe,
)
from soclens.connectors.osint import OSINTClient
from soclens.connectors.recorded_future import RecordedFutureClient
from soclens.connectors.recorded_future.watchlist import filter_watchlist_entities
from soclens.intel_engines.research import classify_research_target

type ClientOrFactory[TClient] = TClient | Callable[[], TClient | None] | None

def register_rf_osint_tools(
    registry: ReadOnlyToolRegistry,
    *,
    get_rf: Callable[[], RecordedFutureClient | None],
    get_osint: Callable[[], OSINTClient | None],
    active_research_fn: Callable[..., Any],
) -> None:
    # ------------------------------------------------------------------
    # D. Recorded Future (8 tools)
    # ------------------------------------------------------------------
    def _rf_search_alerts_handler(args: dict[str, Any]) -> Any:
        client = get_rf()
        if client is None:
            return {"ok": False, "error": "Recorded Future is not configured."}
        return client.search_alerts_v3(
            triggered=_opt_str(args, "triggered"),
            assignee=_opt_str(args, "assignee"),
            status_in_portal=_opt_str(args, "status_in_portal"),
            alert_rule=_opt_str(args, "alert_rule"),
            freetext=_opt_str(args, "freetext"),
            fields=_opt_str_list_or_str(args, "fields"),
            limit=_opt_int(args, "limit", 50, min_val=1, max_val=200),
            offset=_opt_int(args, "offset", 0, min_val=0, max_val=800),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="rf_search_alerts",
            source_category=SOURCE_CATEGORY_RF,
            description="Search Recorded Future classic alerts v3 matching rule/status/text.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "triggered": {"type": "string"},
                    "assignee": {"type": "string"},
                    "status_in_portal": {"type": "string"},
                    "alert_rule": {"type": "string"},
                    "freetext": {"type": "string"},
                    "fields": {"type": "array", "items": {"type": "string"}},
                    "limit": {"type": "integer"},
                    "offset": {"type": "integer"},
                },
            },
            handler=_rf_search_alerts_handler,
            underlying_methods=("search_alerts_v3",),
        )
    )

    def _rf_get_alert_handler(args: dict[str, Any]) -> Any:
        client = get_rf()
        if client is None:
            return {"ok": False, "error": "Recorded Future is not configured."}
        alert_id = _require_str_arg(args, "alert_id")
        return client.get_alert_v3(
            alert_id,
            fields=_opt_str_list_or_str(args, "fields"),
            tagged_text=_opt_bool(args, "tagged_text", False),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="rf_get_alert",
            source_category=SOURCE_CATEGORY_RF,
            description="Fetch full Recorded Future classic alert v3 details by alert_id.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "alert_id": {"type": "string"},
                    "fields": {"type": "array", "items": {"type": "string"}},
                    "tagged_text": {"type": "boolean"},
                },
                "required": ["alert_id"],
            },
            handler=_rf_get_alert_handler,
            underlying_methods=("get_alert_v3",),
        )
    )

    def _rf_search_playbook_alerts_handler(args: dict[str, Any]) -> Any:
        client = get_rf()
        if client is None:
            return {"ok": False, "error": "Recorded Future is not configured."}
        return client.search_playbook_alerts(
            categories=_opt_str_list(args, "categories"),
            statuses=_opt_str_list(args, "statuses"),
            priorities=_opt_str_list(args, "priorities"),
            entities=_opt_str_list(args, "entities"),
            limit=_opt_int(args, "limit", 50, min_val=1, max_val=200),
            offset=_opt_str(args, "offset"),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="rf_search_playbook_alerts",
            source_category=SOURCE_CATEGORY_RF,
            description="Search Recorded Future Playbook Alerts by category, status, or entity.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "categories": {"type": "array", "items": {"type": "string"}},
                    "statuses": {"type": "array", "items": {"type": "string"}},
                    "priorities": {"type": "array", "items": {"type": "string"}},
                    "entities": {"type": "array", "items": {"type": "string"}},
                    "limit": {"type": "integer"},
                    "offset": {"type": "string"},
                },
            },
            handler=_rf_search_playbook_alerts_handler,
            underlying_methods=("search_playbook_alerts",),
        )
    )

    def _rf_get_playbook_alert_handler(args: dict[str, Any]) -> Any:
        client = get_rf()
        if client is None:
            return {"ok": False, "error": "Recorded Future is not configured."}
        alert_id = _require_str_arg(args, "alert_id")
        category = _opt_str(args, "category")
        if category is not None:
            return client.get_playbook_alert(
                category,
                alert_id,
                panels=_opt_str_list(args, "panels"),
            )
        return client.get_playbook_alert_preview(alert_id)

    registry.register(
        ReadOnlyToolSpec(
            name="rf_get_playbook_alert",
            source_category=SOURCE_CATEGORY_RF,
            description="Fetch Recorded Future Playbook Alert panels (or preview if category omitted).",
            parameters_schema={
                "type": "object",
                "properties": {
                    "alert_id": {"type": "string"},
                    "category": {"type": "string"},
                    "panels": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["alert_id"],
            },
            handler=_rf_get_playbook_alert_handler,
            underlying_methods=("get_playbook_alert", "get_playbook_alert_preview"),
        )
    )

    def _rf_lookup_ioc_or_cve_handler(args: dict[str, Any]) -> Any:
        client = get_rf()
        if client is None:
            return {"ok": False, "error": "Recorded Future is not configured."}
        value = _require_str_arg(args, "value")
        entity_type = _opt_str(args, "entity_type") or _infer_rf_v2_entity_type(value)
        return client.v2_lookup(
            entity_type,
            value,
            fields=_opt_str_list_or_str(args, "fields"),
            metadata=_opt_bool(args, "metadata", False),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="rf_lookup_ioc_or_cve",
            source_category=SOURCE_CATEGORY_RF,
            description="Look up an IP, domain, hash, URL, CVE, malware, or company in Recorded Future Connect v2.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "value": {"type": "string"},
                    "entity_type": {"type": "string"},
                    "fields": {"type": "array", "items": {"type": "string"}},
                    "metadata": {"type": "boolean"},
                },
                "required": ["value"],
            },
            handler=_rf_lookup_ioc_or_cve_handler,
            underlying_methods=("v2_lookup",),
        )
    )

    def _rf_search_analyst_notes_handler(args: dict[str, Any]) -> Any:
        client = get_rf()
        if client is None:
            return {"ok": False, "error": "Recorded Future is not configured."}
        return client.search_analyst_notes(
            entity=_opt_str(args, "entity"),
            topic=_opt_str(args, "topic"),
            title=_opt_str(args, "title"),
            label=_opt_str(args, "label"),
            source=_opt_str(args, "source"),
            published=_opt_str(args, "published"),
            limit=_opt_int(args, "limit", 20, min_val=1, max_val=100),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="rf_search_analyst_notes",
            source_category=SOURCE_CATEGORY_RF,
            description="Search Recorded Future Insikt Group / Analyst Notes.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "entity": {"type": "string"},
                    "topic": {"type": "string"},
                    "title": {"type": "string"},
                    "label": {"type": "string"},
                    "source": {"type": "string"},
                    "published": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
            handler=_rf_search_analyst_notes_handler,
            underlying_methods=("search_analyst_notes",),
        )
    )

    def _rf_soar_enrich_handler(args: dict[str, Any]) -> Any:
        client = get_rf()
        if client is None:
            return {"ok": False, "error": "Recorded Future is not configured."}
        raw_iocs = args.get("iocs")
        if not isinstance(raw_iocs, Mapping) or not raw_iocs:
            raise ValueError("Missing or empty required 'iocs' mapping argument.")
        normalized_iocs: dict[str, list[str]] = {}
        for k, v in raw_iocs.items():
            if isinstance(v, Sequence) and not isinstance(v, str):
                vals = [str(item).strip() for item in v if str(item).strip()]
                if vals:
                    normalized_iocs[str(k)] = vals
        if not normalized_iocs:
            raise ValueError("'iocs' mapping must contain at least one non-empty IOC list.")
        return client.soar_enrich(
            normalized_iocs,
            metadata=_opt_bool(args, "metadata", False),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="rf_soar_enrich",
            source_category=SOURCE_CATEGORY_RF,
            description="Batch-enrich IPs, domains, hashes, URLs, or CVEs via Recorded Future SOAR v3.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "iocs": {"type": "object"},
                    "metadata": {"type": "boolean"},
                },
                "required": ["iocs"],
            },
            handler=_rf_soar_enrich_handler,
            underlying_methods=("soar_enrich",),
        )
    )

    def _rf_links_search_handler(args: dict[str, Any]) -> Any:
        client = get_rf()
        if client is None:
            return {"ok": False, "error": "Recorded Future is not configured."}
        entities = _opt_str_list(args, "entities")
        if not entities:
            raise ValueError("Missing or empty required 'entities' list argument.")
        raw_per_type = args.get("per_entity_type")
        per_entity_type = (
            int(raw_per_type)
            if isinstance(raw_per_type, int) and not isinstance(raw_per_type, bool)
            else None
        )
        return client.links_search(
            entities,
            sections=_opt_str_list(args, "sections"),
            entity_types=_opt_str_list(args, "entity_types"),
            timeframe=_opt_str(args, "timeframe"),
            search_scope=_opt_str(args, "search_scope") or "medium",
            per_entity_type=per_entity_type,
        )

    registry.register(
        ReadOnlyToolSpec(
            name="rf_links_search",
            source_category=SOURCE_CATEGORY_RF,
            description="Query Recorded Future entity relationship links across threat intel.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "entities": {"type": "array", "items": {"type": "string"}},
                    "sections": {"type": "array", "items": {"type": "string"}},
                    "entity_types": {"type": "array", "items": {"type": "string"}},
                    "timeframe": {"type": "string"},
                    "search_scope": {"type": "string"},
                    "per_entity_type": {"type": "integer"},
                },
                "required": ["entities"],
            },
            handler=_rf_links_search_handler,
            underlying_methods=("links_search",),
        )
    )

    # ------------------------------------------------------------------
    # E. Watchlists & OSINT (4 tools)
    # ------------------------------------------------------------------
    def _rf_get_watchlists_handler(args: dict[str, Any]) -> Any:
        client = get_rf()
        if client is None:
            return {"ok": False, "error": "Recorded Future is not configured."}
        return client.get_watchlists(
            list_types=_opt_str_list_or_str(args, "list_types"),
            name=_opt_str(args, "name"),
            limit=_opt_int(args, "limit", 100, min_val=1, max_val=200),
            include_all_types=_opt_bool(args, "include_all_types", True),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="rf_get_watchlists",
            source_category=SOURCE_CATEGORY_OSINT,
            description="List Recorded Future watchlists (read-only metadata).",
            parameters_schema={
                "type": "object",
                "properties": {
                    "list_types": {"type": "array", "items": {"type": "string"}},
                    "name": {"type": "string"},
                    "limit": {"type": "integer"},
                    "include_all_types": {"type": "boolean"},
                },
            },
            handler=_rf_get_watchlists_handler,
            underlying_methods=("get_watchlists",),
        )
    )

    def _rf_get_watchlist_entities_handler(args: dict[str, Any]) -> Any:
        client = get_rf()
        if client is None:
            return {"ok": False, "error": "Recorded Future is not configured."}
        list_id = _require_str_arg(args, "list_id")
        entries = client.get_watchlist_entities(list_id)
        query = _opt_str(args, "query")
        if query and isinstance(entries, list):
            return filter_watchlist_entities(entries, query)
        return entries

    registry.register(
        ReadOnlyToolSpec(
            name="rf_get_watchlist_entities",
            source_category=SOURCE_CATEGORY_OSINT,
            description="Fetch entities belonging to a Recorded Future watchlist.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "list_id": {"type": "string"},
                    "query": {"type": "string"},
                },
                "required": ["list_id"],
            },
            handler=_rf_get_watchlist_entities_handler,
            underlying_methods=("get_watchlist_entities",),
        )
    )

    def _osint_enrich_target_handler(args: dict[str, Any]) -> Any:
        client = get_osint()
        if client is None:
            return {"ok": False, "error": "OSINT client is not configured."}
        target = _require_str_arg(args, "target")
        kind = _opt_str(args, "kind")
        if kind is None:
            try:
                kind = classify_research_target(target).detected_kind
            except Exception:
                kind = "auto"
        outcomes = client.enrich_target(
            target,
            kind,
            extracted_domain=_opt_str(args, "extracted_domain"),
            sources=_opt_str_list(args, "sources"),
        )
        return {k: _to_json_safe(v) for k, v in outcomes.items()}

    registry.register(
        ReadOnlyToolSpec(
            name="osint_enrich_target",
            source_category=SOURCE_CATEGORY_OSINT,
            description="Enrich an IP, domain, hash, URL, or CVE using passive OSINT sources.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "kind": {"type": "string"},
                    "extracted_domain": {"type": "string"},
                    "sources": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["target"],
            },
            handler=_osint_enrich_target_handler,
            underlying_methods=("enrich_target",),
        )
    )

    def _unified_research_target_handler(args: dict[str, Any]) -> Any:
        query = _require_str_arg(args, "query")
        want_rf = _opt_bool(args, "include_rf", True)
        want_osint = _opt_bool(args, "include_osint", True)
        rf = get_rf() if want_rf else None
        osint = get_osint() if want_osint else None
        effective_rf = rf if want_rf else None
        if effective_rf is None and not (want_osint and osint is not None):
            return {
                "ok": False,
                "error": "Neither Recorded Future nor OSINT client is configured.",
            }
        dossier = active_research_fn(
            effective_rf,
            query,
            explicit_type=_opt_str(args, "explicit_type"),
            modules=_opt_str_list(args, "modules"),
            deep=_opt_bool(args, "deep", False),
            include_rf=bool(effective_rf is not None and want_rf),
            include_osint=bool(osint is not None and want_osint),
            osint_sources=_opt_str_list(args, "osint_sources"),
            osint_client=osint,
            limit=_opt_int(args, "limit", 20, min_val=1, max_val=100),
        )
        if hasattr(dossier, "to_dict") and callable(dossier.to_dict):
            return dossier.to_dict()
        return _to_json_safe(dossier)

    registry.register(
        ReadOnlyToolSpec(
            name="unified_research_target",
            source_category=SOURCE_CATEGORY_OSINT,
            description="Run unified Recorded Future + passive OSINT threat research on an observable.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "explicit_type": {"type": "string"},
                    "modules": {"type": "array", "items": {"type": "string"}},
                    "deep": {"type": "boolean"},
                    "include_rf": {"type": "boolean"},
                    "include_osint": {"type": "boolean"},
                    "osint_sources": {"type": "array", "items": {"type": "string"}},
                    "limit": {"type": "integer"},
                },
                "required": ["query"],
            },
            handler=_unified_research_target_handler,
            underlying_methods=("research_target",),
        )
    )

