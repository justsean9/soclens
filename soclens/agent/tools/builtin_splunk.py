"""Built-in read-only Splunk Core and Splunk Enterprise Security (ES) tools."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from soclens.agent.policy import (
    SOURCE_CATEGORY_SPLUNK,
    SOURCE_CATEGORY_SPLUNK_ES,
)
from soclens.agent.tools.registry import (
    ReadOnlyToolRegistry,
    ReadOnlyToolSpec,
    _opt_bool,
    _opt_int,
    _opt_str,
    _opt_str_list_or_str,
    _require_str_arg,
)
from soclens.agent.tools.spl_validator import validate_readonly_spl
from soclens.connectors.splunk import SplunkClient
from soclens.connectors.splunk_es import THREAT_INTEL_COLLECTIONS, SplunkESClient

type ClientOrFactory[TClient] = TClient | Callable[[], TClient | None] | None

def register_splunk_tools(
    registry: ReadOnlyToolRegistry,
    *,
    get_splunk: Callable[[], SplunkClient | None],
    get_splunk_es: Callable[[], SplunkESClient | None],
) -> None:
    # ------------------------------------------------------------------
    # A. Splunk SPL (3 tools)
    # ------------------------------------------------------------------
    def _splunk_search_handler(args: dict[str, Any]) -> Any:
        spl = _require_str_arg(args, "spl")
        valid_spl, reason = validate_readonly_spl(spl)
        if not valid_spl:
            return {"ok": False, "blocked": True, "rule": "spl_readonly_violation", "error": reason}
        client = get_splunk()
        if client is None:
            return {"ok": False, "error": "Splunk is not configured."}
        exec_strategy = (_opt_str(args, "execution_strategy") or "auto").lower()
        slice_sec_raw = args.get("slice_seconds")
        slice_sec = int(slice_sec_raw) if isinstance(slice_sec_raw, (int, float)) and slice_sec_raw > 0 else None
        max_slices = _opt_int(args, "max_slices", 40, min_val=1, max_val=40)
        stop_first_raw = args.get("stop_on_first_results")
        stop_first = int(stop_first_raw) if isinstance(stop_first_raw, (int, float)) and stop_first_raw > 0 else None
        earliest = _opt_str(args, "earliest") or "-24h"
        latest = _opt_str(args, "latest") or "now"
        app = _opt_str(args, "app")
        count = _opt_int(args, "count", 50, min_val=1, max_val=200)
        timeout = _opt_int(args, "timeout", 120, min_val=1, max_val=300)
        if exec_strategy == "windowed" or (exec_strategy == "auto" and slice_sec is not None):
            from soclens.connectors.splunk.windowed_slicer import run_windowed_splunk_search

            return run_windowed_splunk_search(
                client,
                spl,
                earliest=earliest,
                latest=latest,
                app=app,
                count=count,
                timeout=timeout,
                slice_seconds=slice_sec,
                max_slices=max_slices,
                stop_on_first_results=stop_first,
            )
        return client.run_search(
            spl,
            earliest=earliest,
            latest=latest,
            app=app,
            count=count,
            offset=_opt_int(args, "offset", 0, min_val=0, max_val=10000),
            timeout=timeout,
        )

    registry.register(
        ReadOnlyToolSpec(
            name="splunk_search",
            source_category=SOURCE_CATEGORY_SPLUNK,
            description=(
                "Execute a read-only Splunk SPL search (mutating commands and backtick macros "
                "are blocked; use splunk_es_list_notables for ES notables). Always target a "
                "concrete index=<name> (check SOC knowledge or call splunk_list_indexes with "
                "include_sourcetypes=true first); avoid slow index=* wildcard scans."
            ),
            parameters_schema={
                "type": "object",
                "properties": {
                    "spl": {"type": "string", "description": "Read-only SPL search query."},
                    "earliest": {"type": "string", "description": "Earliest time (default -24h)."},
                    "latest": {"type": "string", "description": "Latest time (default now)."},
                    "app": {"type": "string", "description": "Optional Splunk app context."},
                    "count": {"type": "integer", "description": "Max results (default 50, max 200)."},
                    "offset": {"type": "integer", "description": "Result offset (default 0)."},
                    "timeout": {"type": "integer", "description": "Search timeout in seconds."},
                    "execution_strategy": {"type": "string", "enum": ["auto", "monolithic", "windowed"]},
                    "slice_seconds": {"type": "integer"},
                    "max_slices": {"type": "integer"},
                    "stop_on_first_results": {"type": "integer"},
                },
                "required": ["spl"],
            },
            handler=_splunk_search_handler,
            underlying_methods=("run_search",),
        )
    )

    def _splunk_list_indexes_handler(args: dict[str, Any]) -> Any:
        client = get_splunk()
        if client is None:
            return {"ok": False, "error": "Splunk is not configured."}
        target_index = _opt_str(args, "index")
        include_sourcetypes = _opt_bool(args, "include_sourcetypes", False)
        if not target_index and not include_sourcetypes:
            return client.list_indexes()

        if target_index and "*" in target_index:
            return {
                "ok": False,
                "error": "Wildcard index '*' is not allowed for index-to-sourcetype discovery; specify a concrete index or omit index with include_sourcetypes=true.",
            }

        earliest = _opt_str(args, "earliest") or "-7d"
        limit = _opt_int(args, "limit", 30, min_val=1, max_val=100)
        sample_fields = _opt_bool(args, "sample_fields", False)
        discover_fn = getattr(client, "discover_index_sourcetype_map", None)
        if callable(discover_fn):
            res = discover_fn(
                indexes=[target_index] if target_index else None,
                earliest=earliest,
                max_indexes=1 if target_index else 25,
                sourcetypes_per_index=limit,
                sample_fields=sample_fields,
            )
            if isinstance(res, Mapping) and "index_sourcetype_map" in res:
                return dict(res)

        # Fallback for mock clients implementing list_indexes + run_search only.
        raw_indexes = (
            [{"name": target_index}] if target_index else (client.list_indexes() or [])
        )
        idx_map: dict[str, list[dict[str, Any]]] = {}
        for idx_item in raw_indexes[:25]:
            if not isinstance(idx_item, Mapping):
                continue
            idx_name = str(idx_item.get("name") or idx_item.get("title") or "").strip()
            if not idx_name or "*" in idx_name or idx_item.get("disabled") is True:
                continue
            esc_idx = idx_name.replace("\\", "\\\\").replace('"', '\\"')
            sr = client.run_search(
                f'| tstats count where index="{esc_idx}" by sourcetype | sort - count | head {limit}',
                earliest=earliest,
                latest="now",
                count=limit,
            )
            rows = sr.get("results") if isinstance(sr, Mapping) and sr.get("status") == "success" else []
            st_list: list[dict[str, Any]] = []
            for row in rows or []:
                if not isinstance(row, Mapping):
                    continue
                st_val = str(row.get("sourcetype") or "").strip()
                if not st_val or st_val == "*":
                    continue
                st_list.append(
                    {
                        "index": idx_name,
                        "sourcetype": st_val,
                        "event_count": row.get("count", 0),
                    }
                )
            idx_map[idx_name] = st_list
        return {
            "ok": True,
            "indexes": list(raw_indexes),
            "index_sourcetype_map": idx_map,
        }

    registry.register(
        ReadOnlyToolSpec(
            name="splunk_list_indexes",
            source_category=SOURCE_CATEGORY_SPLUNK,
            description=(
                "List available Splunk indexes and optionally discover sourcetypes under each "
                "concrete index (index -> sourcetypes map)."
            ),
            parameters_schema={
                "type": "object",
                "properties": {
                    "index": {
                        "type": "string",
                        "description": "Optional concrete index name to inspect sourcetypes under.",
                    },
                    "include_sourcetypes": {
                        "type": "boolean",
                        "description": "When true, discover sourcetypes mapped under each accessible index.",
                    },
                    "earliest": {
                        "type": "string",
                        "description": "Earliest time window for sourcetype discovery (default -7d).",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max sourcetypes per index (default 30).",
                    },
                    "sample_fields": {
                        "type": "boolean",
                        "description": "When true, sample schema field names for top sourcetypes.",
                    },
                },
            },
            handler=_splunk_list_indexes_handler,
            underlying_methods=("list_indexes", "discover_index_sourcetype_map", "run_search"),
        )
    )

    def _splunk_list_saved_searches_handler(args: dict[str, Any]) -> Any:
        client = get_splunk()
        if client is None:
            return {"ok": False, "error": "Splunk is not configured."}
        return client.list_saved_searches(
            app=_opt_str(args, "app"),
            search_filter=_opt_str(args, "search_filter"),
            count=_opt_int(args, "count", 100, min_val=1, max_val=200),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="splunk_list_saved_searches",
            source_category=SOURCE_CATEGORY_SPLUNK,
            description="List Splunk saved searches (metadata only; does not dispatch).",
            parameters_schema={
                "type": "object",
                "properties": {
                    "app": {"type": "string"},
                    "search_filter": {"type": "string"},
                    "count": {"type": "integer"},
                },
            },
            handler=_splunk_list_saved_searches_handler,
            underlying_methods=("list_saved_searches",),
        )
    )

    # ------------------------------------------------------------------
    # B. Splunk ES (7 tools)
    # ------------------------------------------------------------------
    def _es_list_notables_handler(args: dict[str, Any]) -> Any:
        client = get_splunk_es()
        if client is None:
            return {"ok": False, "error": "Splunk ES is not configured."}
        return client.list_notables(
            earliest=_opt_str(args, "earliest") or "-24h",
            latest=_opt_str(args, "latest") or "now",
            urgency=_opt_str(args, "urgency"),
            status=_opt_str(args, "status"),
            owner=_opt_str(args, "owner"),
            rule_name=_opt_str(args, "rule_name"),
            search_text=_opt_str(args, "search_text"),
            limit=_opt_int(args, "limit", 50, min_val=1, max_val=200),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="splunk_es_list_notables",
            source_category=SOURCE_CATEGORY_SPLUNK_ES,
            description="List Splunk Enterprise Security notable events matching filters.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "earliest": {"type": "string"},
                    "latest": {"type": "string"},
                    "urgency": {"type": "string"},
                    "status": {"type": "string"},
                    "owner": {"type": "string"},
                    "rule_name": {"type": "string"},
                    "search_text": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
            handler=_es_list_notables_handler,
            underlying_methods=("list_notables",),
        )
    )

    def _es_get_finding_handler(args: dict[str, Any]) -> Any:
        client = get_splunk_es()
        if client is None:
            return {"ok": False, "error": "Splunk ES is not configured."}
        finding_id = _require_str_arg(args, "finding_id")
        return client.get_finding(
            finding_id,
            earliest=_opt_str(args, "earliest"),
            latest=_opt_str(args, "latest"),
            normalize=_opt_bool(args, "normalize", True),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="splunk_es_get_finding",
            source_category=SOURCE_CATEGORY_SPLUNK_ES,
            description="Fetch a single Splunk ES Mission Control finding by finding_id.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "finding_id": {"type": "string"},
                    "earliest": {"type": "string"},
                    "latest": {"type": "string"},
                    "normalize": {"type": "boolean"},
                },
                "required": ["finding_id"],
            },
            handler=_es_get_finding_handler,
            underlying_methods=("get_finding",),
        )
    )

    def _es_list_investigations_handler(args: dict[str, Any]) -> Any:
        client = get_splunk_es()
        if client is None:
            return {"ok": False, "error": "Splunk ES is not configured."}
        return client.list_investigations(
            ids=_opt_str_list_or_str(args, "ids"),
            status=_opt_str(args, "status"),
            owner=_opt_str(args, "owner"),
            urgency=_opt_str(args, "urgency"),
            disposition=_opt_str(args, "disposition"),
            normalized_risk_object=_opt_str(args, "normalized_risk_object"),
            limit=_opt_int(args, "limit", 50, min_val=1, max_val=200),
            offset=_opt_int(args, "offset", 0, min_val=0, max_val=10000),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="splunk_es_list_investigations",
            source_category=SOURCE_CATEGORY_SPLUNK_ES,
            description="List Splunk ES investigations with optional status/owner/risk filters.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "ids": {"type": "array", "items": {"type": "string"}},
                    "status": {"type": "string"},
                    "owner": {"type": "string"},
                    "urgency": {"type": "string"},
                    "disposition": {"type": "string"},
                    "normalized_risk_object": {"type": "string"},
                    "limit": {"type": "integer"},
                    "offset": {"type": "integer"},
                },
            },
            handler=_es_list_investigations_handler,
            underlying_methods=("list_investigations",),
        )
    )

    def _es_list_risk_events_handler(args: dict[str, Any]) -> Any:
        client = get_splunk_es()
        if client is None:
            return {"ok": False, "error": "Splunk ES is not configured."}
        return client.list_risk_events(
            risk_object=_opt_str(args, "risk_object"),
            earliest=_opt_str(args, "earliest") or "-24h",
            latest=_opt_str(args, "latest") or "now",
            limit=_opt_int(args, "limit", 50, min_val=1, max_val=200),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="splunk_es_list_risk_events",
            source_category=SOURCE_CATEGORY_SPLUNK_ES,
            description="List Splunk ES risk index events for a risk object or timeframe.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "risk_object": {"type": "string"},
                    "earliest": {"type": "string"},
                    "latest": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
            handler=_es_list_risk_events_handler,
            underlying_methods=("list_risk_events",),
        )
    )

    def _es_lookup_asset_handler(args: dict[str, Any]) -> Any:
        client = get_splunk_es()
        if client is None:
            return {"ok": False, "error": "Splunk ES is not configured."}
        return client.lookup_asset(
            query=_opt_str(args, "query") or "",
            limit=_opt_int(args, "limit", 50, min_val=1, max_val=200),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="splunk_es_lookup_asset",
            source_category=SOURCE_CATEGORY_SPLUNK_ES,
            description="Look up asset records in the Splunk ES asset identity framework.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
            handler=_es_lookup_asset_handler,
            underlying_methods=("lookup_asset",),
        )
    )

    def _es_lookup_identity_handler(args: dict[str, Any]) -> Any:
        client = get_splunk_es()
        if client is None:
            return {"ok": False, "error": "Splunk ES is not configured."}
        return client.lookup_identity(
            query=_opt_str(args, "query") or "",
            limit=_opt_int(args, "limit", 50, min_val=1, max_val=200),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="splunk_es_lookup_identity",
            source_category=SOURCE_CATEGORY_SPLUNK_ES,
            description="Look up user/identity records in Splunk ES.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
            handler=_es_lookup_identity_handler,
            underlying_methods=("lookup_identity",),
        )
    )

    def _es_query_threat_intel_handler(args: dict[str, Any]) -> Any:
        client = get_splunk_es()
        if client is None:
            return {"ok": False, "error": "Splunk ES is not configured."}
        collection = _require_str_arg(args, "collection")
        raw_query = args.get("query")
        query_dict = dict(raw_query) if isinstance(raw_query, Mapping) else None
        return client.query_threat_intel(
            collection,
            query=query_dict,
            limit=_opt_int(args, "limit", 50, min_val=1, max_val=200),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="splunk_es_query_threat_intel",
            source_category=SOURCE_CATEGORY_SPLUNK_ES,
            description="Query a Splunk ES threat intelligence KVStore collection.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "collection": {"type": "string", "enum": list(THREAT_INTEL_COLLECTIONS)},
                    "query": {"type": "object"},
                    "limit": {"type": "integer"},
                },
                "required": ["collection"],
            },
            handler=_es_query_threat_intel_handler,
            underlying_methods=("query_threat_intel",),
        )
    )

