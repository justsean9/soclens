"""Built-in local DB-first read-only tools (zero external API calls)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from soclens.agent.tools.registry import (
    ReadOnlyToolRegistry,
    ReadOnlyToolSpec,
    _opt_int,
    _opt_str,
    _to_json_safe,
)
from soclens.agent_audit import redact_sensitive_data
from soclens.agent_policy import (
    SOURCE_CATEGORY_LOCAL,
)

type ClientOrFactory[TClient] = TClient | Callable[[], TClient | None] | None

def register_local_db_tools(
    registry: ReadOnlyToolRegistry,
    *,
    get_storage: Callable[[], Any | None],
    get_learning_manager: Callable[[], Any | None],
    is_mock_isolated: Callable[[], bool] | bool = False,
    mock_local_alerts_fn: Callable[..., list[dict[str, Any]]] | None = None,
    mock_local_iocs_fn: Callable[..., list[dict[str, Any]]] | None = None,
) -> None:
    # ------------------------------------------------------------------
    # F. Local DB-First Tools (3 tools, zero external API calls)
    # ------------------------------------------------------------------
    def is_isolated_mode() -> bool:
        if callable(is_mock_isolated):
            try:
                return bool(is_mock_isolated())
            except Exception:
                return False
        return bool(is_mock_isolated)

    def _local_search_alerts_history_handler(args: dict[str, Any]) -> Any:
        query = _opt_str(args, "query") or ""
        source = _opt_str(args, "source")
        limit = _opt_int(args, "limit", 25, min_val=1, max_val=200)
        if is_isolated_mode():
            if callable(mock_local_alerts_fn):
                rows = mock_local_alerts_fn(query, source=source, limit=limit)
                items = _to_json_safe(redact_sensitive_data(list(rows))) if isinstance(rows, Sequence) else []
                return {"ok": True, "query": query, "count": len(items), "items": items, "isolated_mock_mode": True}
            return {"ok": True, "query": query, "count": 0, "items": [], "isolated_mock_mode": True}
        stor = get_storage()
        if not query or stor is None:
            return {"ok": True, "query": query, "count": 0, "items": []}
        try:
            rows = stor.search_alerts_history(query, source=source, limit=limit)
        except TypeError:
            rows = stor.search_alerts_history(query, limit=limit)
        safe_rows = redact_sensitive_data(list(rows) if isinstance(rows, Sequence) else [])
        items = _to_json_safe(safe_rows) if isinstance(safe_rows, list) else []
        return {"ok": True, "query": query, "count": len(items), "items": items}

    registry.register(
        ReadOnlyToolSpec(
            name="local_search_alerts_history",
            source_category=SOURCE_CATEGORY_LOCAL,
            description=(
                "Search SOCLens's local historical alerts database (SQLite FTS5 / SQL DB) "
                "before issuing external SOC API queries."
            ),
            parameters_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "source": {"type": "string"},
                    "limit": {"type": "integer"},
                },
                "required": ["query"],
            },
            handler=_local_search_alerts_history_handler,
            underlying_methods=("search_alerts_history",),
        )
    )

    def _local_lookup_ioc_sightings_handler(args: dict[str, Any]) -> Any:
        indicator = _opt_str(args, "indicator") or ""
        limit = _opt_int(args, "limit", 50, min_val=1, max_val=200)
        if is_isolated_mode():
            if callable(mock_local_iocs_fn) and indicator:
                rows = mock_local_iocs_fn(indicator, limit=limit)
                sightings = _to_json_safe(redact_sensitive_data(list(rows))) if isinstance(rows, Sequence) else []
                return {"ok": True, "indicator": indicator, "count": len(sightings), "sightings": sightings, "isolated_mock_mode": True}
            return {"ok": True, "indicator": indicator, "count": 0, "sightings": [], "isolated_mock_mode": True}
        stor = get_storage()
        if not indicator or stor is None:
            return {"ok": True, "indicator": indicator, "count": 0, "sightings": []}
        try:
            rows = stor.lookup_ioc_sightings(indicator, limit=limit)
        except TypeError:
            rows = stor.lookup_ioc_sightings(indicator)
        safe_rows = redact_sensitive_data(list(rows) if isinstance(rows, Sequence) else [])
        sightings = _to_json_safe(safe_rows) if isinstance(safe_rows, list) else []
        return {"ok": True, "indicator": indicator, "count": len(sightings), "sightings": sightings}

    registry.register(
        ReadOnlyToolSpec(
            name="local_lookup_ioc_sightings",
            source_category=SOURCE_CATEGORY_LOCAL,
            description=(
                "Look up historical local sightings of an IP, CIDR, domain, hash, or CVE "
                "in SOCLens's local database before calling external threat intel APIs."
            ),
            parameters_schema={
                "type": "object",
                "properties": {
                    "indicator": {"type": "string"},
                    "limit": {"type": "integer"},
                },
                "required": ["indicator"],
            },
            handler=_local_lookup_ioc_sightings_handler,
            underlying_methods=("lookup_ioc_sightings",),
        )
    )

    def _local_search_soc_knowledge_handler(args: dict[str, Any]) -> Any:
        query = _opt_str(args, "query") or ""
        category = _opt_str(args, "category")
        limit = _opt_int(args, "limit", 20, min_val=1, max_val=200)
        if is_isolated_mode():
            return {"ok": True, "query": query, "count": 0, "entries": [], "isolated_mock_mode": True}
        if not query:
            return {"ok": True, "query": query, "count": 0, "entries": []}
        lm = get_learning_manager()
        stor = get_storage()
        raw_entries: Any = []
        if lm is not None and callable(getattr(lm, "match_relevant_entries", None)):
            matched = lm.match_relevant_entries(query, max_chars=4000)
            items_list = list(matched) if isinstance(matched, Sequence) else []
            if category:
                items_list = [
                    it
                    for it in items_list
                    if (
                        it.get("category")
                        if isinstance(it, Mapping)
                        else getattr(it, "category", None)
                    )
                    == category
                ]
            raw_entries = items_list[:limit]
        elif stor is not None:
            try:
                raw_entries = stor.search_learnings(
                    query,
                    status="active",
                    category=category,
                    limit=limit,
                )
            except TypeError:
                raw_entries = stor.search_learnings(query, limit=limit)
        safe_raw = _to_json_safe(list(raw_entries) if isinstance(raw_entries, Sequence) else [])
        redacted_entries = redact_sensitive_data(safe_raw, preserve_env_var_refs=True)
        entries = redacted_entries if isinstance(redacted_entries, list) else []
        return {"ok": True, "query": query, "count": len(entries), "entries": entries}

    registry.register(
        ReadOnlyToolSpec(
            name="local_search_soc_knowledge",
            source_category=SOURCE_CATEGORY_LOCAL,
            description=(
                "Search SOCLens's local base knowledge, playbooks, and learned SOC facts "
                "before issuing external queries."
            ),
            parameters_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "category": {"type": "string"},
                    "limit": {"type": "integer"},
                },
                "required": ["query"],
            },
            handler=_local_search_soc_knowledge_handler,
            underlying_methods=("search_learnings",),
        )
    )
