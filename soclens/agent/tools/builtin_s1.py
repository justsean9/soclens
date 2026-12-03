"""Built-in read-only SentinelOne Singularity tools."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from typing import Any

from soclens.agent.policy import (
    SOURCE_CATEGORY_S1,
)
from soclens.agent.tools.registry import (
    ReadOnlyToolRegistry,
    ReadOnlyToolSpec,
    _opt_int,
    _opt_str,
    _opt_str_list_or_str,
    _require_str_arg,
)
from soclens.connectors.sentinelone import SentinelOneClient

type ClientOrFactory[TClient] = TClient | Callable[[], TClient | None] | None

def register_s1_tools(
    registry: ReadOnlyToolRegistry,
    *,
    get_s1: Callable[[], SentinelOneClient | None],
    get_storage: Callable[[], Any | None],
    get_splunk_es: Callable[[], Any | None],
) -> None:
    # ------------------------------------------------------------------
    # C. SentinelOne (7 tools)
    # ------------------------------------------------------------------
    def _enrich_s1_items(items: Any) -> Any:
        if not isinstance(items, list) or not items:
            return items
        stor = get_storage()
        if stor is None:
            return items
        try:
            from soclens.connectors.sentinelone.site_mapper import S1SiteResolver

            resolver = S1SiteResolver(
                storage=stor,
                s1_clients_fn=lambda: (
                    [("primary", "Primary", cli)] if (cli := get_s1()) is not None else []
                ),
                es_clients_fn=lambda: (
                    [("primary", "Primary", cli)] if (cli := get_splunk_es()) is not None else []
                ),
            )
            return resolver.resolve_items(items, allow_live_api=False, persist=False)
        except Exception:
            return items


    def _s1_list_threats_handler(args: dict[str, Any]) -> Any:
        client = get_s1()
        if client is None:
            return {"ok": False, "error": "SentinelOne is not configured."}
        return _enrich_s1_items(
            client.list_threats(
                query=_opt_str(args, "query"),
                incident_statuses=_opt_str_list_or_str(args, "incident_statuses"),
                analyst_verdicts=_opt_str_list_or_str(args, "analyst_verdicts"),
                resolved=args.get("resolved") if isinstance(args.get("resolved"), bool) else None,
                computer_name=_opt_str(args, "computer_name"),
                account_ids=_opt_str_list_or_str(args, "account_ids"),
                site_ids=_opt_str_list_or_str(args, "site_ids"),
                created_after=_opt_str(args, "created_after"),
                created_before=_opt_str(args, "created_before"),
                limit=_opt_int(args, "limit", 50, min_val=1, max_val=200),
            )
        )

    registry.register(
        ReadOnlyToolSpec(
            name="s1_list_threats",
            source_category=SOURCE_CATEGORY_S1,
            description="List SentinelOne endpoint threats matching query or status filters.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "incident_statuses": {"type": "array", "items": {"type": "string"}},
                    "analyst_verdicts": {"type": "array", "items": {"type": "string"}},
                    "resolved": {"type": "boolean"},
                    "computer_name": {"type": "string"},
                    "account_ids": {"type": "array", "items": {"type": "string"}},
                    "site_ids": {"type": "array", "items": {"type": "string"}},
                    "created_after": {"type": "string"},
                    "created_before": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
            handler=_s1_list_threats_handler,
            underlying_methods=("list_threats",),
        )
    )

    def _s1_get_threat_timeline_handler(args: dict[str, Any]) -> Any:
        client = get_s1()
        if client is None:
            return {"ok": False, "error": "SentinelOne is not configured."}
        threat_id = _require_str_arg(args, "threat_id")
        return client.get_threat_timeline(
            threat_id,
            limit=_opt_int(args, "limit", 100, min_val=1, max_val=200),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="s1_get_threat_timeline",
            source_category=SOURCE_CATEGORY_S1,
            description="Get timeline events for a SentinelOne threat by threat_id.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "threat_id": {"type": "string"},
                    "limit": {"type": "integer"},
                },
                "required": ["threat_id"],
            },
            handler=_s1_get_threat_timeline_handler,
            underlying_methods=("get_threat_timeline",),
        )
    )

    def _s1_list_cloud_alerts_handler(args: dict[str, Any]) -> Any:
        client = get_s1()
        if client is None:
            return {"ok": False, "error": "SentinelOne is not configured."}
        return _enrich_s1_items(
            client.list_cloud_alerts(
                query=_opt_str(args, "query"),
                incident_statuses=_opt_str_list_or_str(args, "incident_statuses"),
                analyst_verdicts=_opt_str_list_or_str(args, "analyst_verdicts"),
                severities=_opt_str_list_or_str(args, "severities"),
                rule_name=_opt_str(args, "rule_name"),
                computer_name=_opt_str(args, "computer_name"),
                sha1=_opt_str(args, "sha1"),
                account_ids=_opt_str_list_or_str(args, "account_ids"),
                site_ids=_opt_str_list_or_str(args, "site_ids"),
                created_after=_opt_str(args, "created_after"),
                created_before=_opt_str(args, "created_before"),
                limit=_opt_int(args, "limit", 50, min_val=1, max_val=200),
            )
        )

    registry.register(
        ReadOnlyToolSpec(
            name="s1_list_cloud_alerts",
            source_category=SOURCE_CATEGORY_S1,
            description="List SentinelOne Cloud/STAR alerts matching query or IOC filters.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "incident_statuses": {"type": "array", "items": {"type": "string"}},
                    "analyst_verdicts": {"type": "array", "items": {"type": "string"}},
                    "severities": {"type": "array", "items": {"type": "string"}},
                    "rule_name": {"type": "string"},
                    "computer_name": {"type": "string"},
                    "sha1": {"type": "string"},
                    "account_ids": {"type": "array", "items": {"type": "string"}},
                    "site_ids": {"type": "array", "items": {"type": "string"}},
                    "created_after": {"type": "string"},
                    "created_before": {"type": "string"},
                    "limit": {"type": "integer"},
                },
            },
            handler=_s1_list_cloud_alerts_handler,
            underlying_methods=("list_cloud_alerts",),
        )
    )

    def _s1_list_agents_handler(args: dict[str, Any]) -> Any:
        client = get_s1()
        if client is None:
            return {"ok": False, "error": "SentinelOne is not configured."}
        return _enrich_s1_items(
            client.list_agents(
                query=_opt_str(args, "query"),
                computer_name=_opt_str(args, "computer_name"),
                is_active=args.get("is_active") if isinstance(args.get("is_active"), bool) else None,
                infected=args.get("infected") if isinstance(args.get("infected"), bool) else None,
                network_status=_opt_str(args, "network_status"),
                os_types=_opt_str_list_or_str(args, "os_types"),
                account_ids=_opt_str_list_or_str(args, "account_ids"),
                site_ids=_opt_str_list_or_str(args, "site_ids"),
                limit=_opt_int(args, "limit", 50, min_val=1, max_val=200),
            )
        )

    registry.register(
        ReadOnlyToolSpec(
            name="s1_list_agents",
            source_category=SOURCE_CATEGORY_S1,
            description="List SentinelOne endpoint agents matching hostname, OS, or health filters.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "computer_name": {"type": "string"},
                    "is_active": {"type": "boolean"},
                    "infected": {"type": "boolean"},
                    "network_status": {"type": "string"},
                    "os_types": {"type": "array", "items": {"type": "string"}},
                    "account_ids": {"type": "array", "items": {"type": "string"}},
                    "site_ids": {"type": "array", "items": {"type": "string"}},
                    "limit": {"type": "integer"},
                },
            },
            handler=_s1_list_agents_handler,
            underlying_methods=("list_agents",),
        )
    )

    def _s1_get_agent_handler(args: dict[str, Any]) -> Any:
        client = get_s1()
        if client is None:
            return {"ok": False, "error": "SentinelOne is not configured."}
        agent_id = _require_str_arg(args, "agent_id")
        res = client.get_agent(agent_id)
        if isinstance(res, Mapping):
            enriched = _enrich_s1_items([dict(res)])
            return enriched[0] if enriched else res
        return res

    registry.register(
        ReadOnlyToolSpec(
            name="s1_get_agent",
            source_category=SOURCE_CATEGORY_S1,
            description="Fetch detailed SentinelOne metadata for a specific agent_id.",
            parameters_schema={
                "type": "object",
                "properties": {"agent_id": {"type": "string"}},
                "required": ["agent_id"],
            },
            handler=_s1_get_agent_handler,
            underlying_methods=("get_agent",),
        )
    )

    def _s1_list_activities_handler(args: dict[str, Any]) -> Any:
        client = get_s1()
        if client is None:
            return {"ok": False, "error": "SentinelOne is not configured."}
        return client.list_activities(
            activity_types=_opt_str_list_or_str(args, "activity_types"),
            agent_ids=_opt_str_list_or_str(args, "agent_ids"),
            threat_ids=_opt_str_list_or_str(args, "threat_ids"),
            query=_opt_str(args, "query"),
            account_ids=_opt_str_list_or_str(args, "account_ids"),
            site_ids=_opt_str_list_or_str(args, "site_ids"),
            limit=_opt_int(args, "limit", 50, min_val=1, max_val=200),
        )

    registry.register(
        ReadOnlyToolSpec(
            name="s1_list_activities",
            source_category=SOURCE_CATEGORY_S1,
            description="List SentinelOne activity audit records for agents or threats.",
            parameters_schema={
                "type": "object",
                "properties": {
                    "activity_types": {"type": "array", "items": {"type": "string"}},
                    "agent_ids": {"type": "array", "items": {"type": "string"}},
                    "threat_ids": {"type": "array", "items": {"type": "string"}},
                    "query": {"type": "string"},
                    "account_ids": {"type": "array", "items": {"type": "string"}},
                    "site_ids": {"type": "array", "items": {"type": "string"}},
                    "limit": {"type": "integer"},
                },
            },
            handler=_s1_list_activities_handler,
            underlying_methods=("list_activities",),
        )
    )

    def _s1_dv_query_handler(args: dict[str, Any]) -> Any:
        client = get_s1()
        if client is None:
            return {"ok": False, "error": "SentinelOne is not configured."}
        query = _require_str_arg(args, "query")
        from_date = _require_str_arg(args, "from_date")
        to_date = _require_str_arg(args, "to_date")
        limit = _opt_int(args, "limit", 100, min_val=1, max_val=200)
        raw_timeout = args.get("poll_timeout_seconds", 15.0)
        poll_timeout = (
            float(raw_timeout)
            if isinstance(raw_timeout, (int, float)) and not isinstance(raw_timeout, bool)
            else 15.0
        )
        poll_timeout = max(0.05, min(poll_timeout, 120.0))
        raw_interval = args.get("poll_interval_seconds", 0.5)
        poll_interval = (
            float(raw_interval)
            if isinstance(raw_interval, (int, float)) and not isinstance(raw_interval, bool)
            else 0.5
        )
        poll_interval = max(0.0, min(poll_interval, 5.0))

        init_resp = client.create_dv_query(
            query,
            from_date,
            to_date,
            account_ids=_opt_str_list_or_str(args, "account_ids"),
            site_ids=_opt_str_list_or_str(args, "site_ids"),
            group_ids=_opt_str_list_or_str(args, "group_ids"),
            query_type=_opt_str(args, "query_type") or "events",
        )
        data_obj = init_resp.get("data") if isinstance(init_resp, Mapping) else None
        query_id = ""
        if isinstance(data_obj, Mapping):
            query_id = str(data_obj.get("queryId") or "").strip()
        if not query_id and isinstance(init_resp, Mapping):
            query_id = str(init_resp.get("queryId") or "").strip()
        if not query_id:
            return {"ok": False, "error": "SentinelOne DV query did not return a queryId."}

        deadline = time.monotonic() + poll_timeout
        max_polls = 200
        polls = 0
        while polls < max_polls:
            polls += 1
            status_resp = client.get_dv_query_status(query_id)
            status_data = status_resp.get("data") if isinstance(status_resp, Mapping) else {}
            if not isinstance(status_data, Mapping):
                status_data = {}
            state = str(status_data.get("responseState") or "").strip().upper()
            progress = status_data.get("progressStatus")

            if state == "EMPTY_RESULTS":
                return {"query_id": query_id, "status": state, "events": []}
            if state in {"FINISHED", "DONE", "COMPLETED"} or progress == 100:
                events = client.get_dv_events(query_id, limit=limit)
                return {"query_id": query_id, "status": state or "FINISHED", "events": events}
            if state in {"FAILED", "ERROR", "CANCELLED", "TIMED_OUT"}:
                return {
                    "ok": False,
                    "error": f"SentinelOne DV query {query_id} ended with state {state}.",
                }
            if time.monotonic() >= deadline:
                break
            if poll_interval > 0:
                time.sleep(poll_interval)

        return {"ok": False, "error": f"SentinelOne DV query {query_id} timed out polling."}

    registry.register(
        ReadOnlyToolSpec(
            name="s1_dv_query",
            source_category=SOURCE_CATEGORY_S1,
            description=(
                "Run a read-only SentinelOne Deep Visibility telemetry query and return events."
            ),
            parameters_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "from_date": {"type": "string"},
                    "to_date": {"type": "string"},
                    "account_ids": {"type": "array", "items": {"type": "string"}},
                    "site_ids": {"type": "array", "items": {"type": "string"}},
                    "group_ids": {"type": "array", "items": {"type": "string"}},
                    "query_type": {"type": "string"},
                    "limit": {"type": "integer"},
                    "slice_seconds": {"type": "integer"},
                },
                "required": ["query", "from_date", "to_date"],
            },
            handler=_s1_dv_query_handler,
            underlying_methods=("create_dv_query", "get_dv_query_status", "get_dv_events"),
        )
    )

