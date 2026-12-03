"""Built-in local DB-first read-only tools (zero external API calls)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from soclens.agent.audit import redact_sensitive_data
from soclens.agent.policy import (
    SOURCE_CATEGORY_LOCAL,
)
from soclens.agent.tools.registry import (
    ReadOnlyToolRegistry,
    ReadOnlyToolSpec,
    _opt_int,
    _opt_str,
    _to_json_safe,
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

    def _local_lookup_entity_graph_handler(args: dict[str, Any]) -> Any:
        query = _opt_str(args, "query") or ""
        target_query = _opt_str(args, "target_query") or ""
        entity_type = _opt_str(args, "entity_type")
        max_hops = _opt_int(args, "max_hops", 2, min_val=1, max_val=4)
        as_of_raw = args.get("as_of")
        as_of_epoch: float | None = None
        if as_of_raw is not None and str(as_of_raw).strip():
            try:
                as_of_epoch = float(as_of_raw)
            except (TypeError, ValueError):
                as_of_epoch = None
        if is_isolated_mode():
            return {"ok": True, "query": query, "nodes": [], "edges": [], "paths": [], "isolated_mock_mode": True}
        stor = get_storage()
        if stor is None or not callable(getattr(stor, "list_entities", None)):
            return {"ok": True, "query": query, "nodes": [], "edges": [], "paths": []}

        from soclens.agent.learning.graph_engine import EntityGraphEngine

        engine = EntityGraphEngine(stor)
        seeds = [s for s in (query, target_query) if s]
        hood = engine.neighborhood(seeds, max_hops=max_hops, as_of_epoch=as_of_epoch)
        nodes = hood.get("nodes") or []
        if entity_type:
            nodes = [n for n in nodes if n.get("entity_type") == entity_type or n.get("entity_id") in hood.get("seed_entity_ids", [])]
        paths = (
            engine.shortest_attack_paths(query, target_query, as_of_epoch=as_of_epoch)
            if query and target_query
            else []
        )
        safe_nodes = redact_sensitive_data(nodes, preserve_env_var_refs=True)
        safe_edges = redact_sensitive_data(hood.get("edges") or [], preserve_env_var_refs=True)
        safe_paths = redact_sensitive_data(paths, preserve_env_var_refs=True)
        return {
            "ok": True,
            "query": query,
            "target_query": target_query,
            "nodes": _to_json_safe(safe_nodes) if isinstance(safe_nodes, list) else [],
            "edges": _to_json_safe(safe_edges) if isinstance(safe_edges, list) else [],
            "paths": _to_json_safe(safe_paths) if isinstance(safe_paths, list) else [],
        }

    registry.register(
        ReadOnlyToolSpec(
            name="local_lookup_entity_graph",
            source_category=SOURCE_CATEGORY_LOCAL,
            description=(
                "Query SOCLens's temporal CIM/ES/S1/RF entity graph for 1-4 hop neighborhoods, "
                "VIP/watchlist/terminated/masquerade attributes, and shortest connecting attack paths."
            ),
            parameters_schema={
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "target_query": {"type": "string"},
                    "entity_type": {"type": "string"},
                    "max_hops": {"type": "integer"},
                    "as_of": {"type": "number"},
                },
                "required": ["query"],
            },
            handler=_local_lookup_entity_graph_handler,
            underlying_methods=("list_entities", "list_entity_edges"),
        )
    )

    def _local_propose_query_strategy_handler(args: dict[str, Any]) -> Any:
        connector = _opt_str(args, "connector") or "splunk"
        target_scope = _opt_str(args, "target_scope") or "splunk_general"
        title = _opt_str(args, "title") or f"Optimized {connector} query on {target_scope}"
        before_q = _opt_str(args, "before_query") or ""
        after_q = _opt_str(args, "after_query") or ""
        rationale = _opt_str(args, "rationale") or ""
        tenant_id = _opt_str(args, "tenant_id") or ""
        slice_sec_raw = args.get("recommended_slice_seconds")
        slice_sec = int(slice_sec_raw) if isinstance(slice_sec_raw, (int, float)) and slice_sec_raw > 0 else None
        raw_tags = args.get("tags")
        tags_list = [str(t).strip() for t in raw_tags if str(t).strip()] if isinstance(raw_tags, list) else []

        if not after_q:
            return {"ok": False, "error": "after_query is required."}
        if is_isolated_mode():
            return {"ok": True, "staged": False, "isolated_mock_mode": True}

        stor = get_storage()
        if stor is None or not callable(getattr(stor, "upsert_learning", None)):
            return {"ok": False, "error": "Local storage unavailable."}

        from soclens.agent.guards import PromptAndSecretGuard

        content = (
            f"Scope: {target_scope} | Strategy: {rationale}\n"
            f"Before: {before_q}\nAfter: {after_q}"
        )
        safe_content = str(redact_sensitive_data(content, preserve_env_var_refs=True))
        guard = PromptAndSecretGuard().scan_candidate(safe_content)
        if not guard.allowed:
            return {
                "ok": False,
                "blocked": True,
                "rule": "guard_rejected",
                "error": "; ".join(guard.blocked_reasons),
            }

        fp = f"qstrat:{connector}:{target_scope}".lower()[:128]
        existing = stor.get_learning_by_fingerprint(fp)
        if existing is not None and bool(existing.get("locked", False)):
            return {
                "ok": False,
                "blocked": True,
                "rule": "locked_pin",
                "error": f"Strategy '{existing.get('id')}' is locked by an analyst pin.",
            }

        lm = get_learning_manager()
        learning_mode = "manual"
        if lm is not None and callable(getattr(lm, "get_learning_mode", None)):
            learning_mode = str(lm.get_learning_mode() or "manual")
        status = "active" if learning_mode == "auto" else "pending"

        saved = stor.upsert_learning(
            entry_id=existing["id"] if existing else None,
            fingerprint=fp,
            category="query_strategy",
            title=str(redact_sensitive_data(title, preserve_env_var_refs=True)),
            content=safe_content,
            source="ai_takeaway",
            status=status,
            confidence=0.88,
            tenant_id=tenant_id,
            tenant_field="tenant" if tenant_id else "",
            tags=list(dict.fromkeys(["query_strategy", connector, target_scope, *tags_list])),
            metadata={
                "connector": connector,
                "target_scope": target_scope,
                "before_query": str(redact_sensitive_data(before_q, preserve_env_var_refs=True)),
                "after_query": str(redact_sensitive_data(after_q, preserve_env_var_refs=True)),
                "recommended_slice_seconds": slice_sec,
            },
            dedupe_by_fingerprint=True,
        )
        return {"ok": True, "status": status, "entry": _to_json_safe(saved)}

    registry.register(
        ReadOnlyToolSpec(
            name="local_propose_query_strategy",
            source_category=SOURCE_CATEGORY_LOCAL,
            description=(
                "Propose or refine a local query_strategy skill in soc_learnings when you discover "
                "a faster SPL/tstats/windowed-slicing or S1/RF query pattern (strictly local DB only)."
            ),
            parameters_schema={
                "type": "object",
                "properties": {
                    "connector": {"type": "string"},
                    "target_scope": {"type": "string"},
                    "title": {"type": "string"},
                    "before_query": {"type": "string"},
                    "after_query": {"type": "string"},
                    "rationale": {"type": "string"},
                    "recommended_slice_seconds": {"type": "integer"},
                    "tenant_id": {"type": "string"},
                    "tags": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["connector", "target_scope", "after_query"],
            },
            handler=_local_propose_query_strategy_handler,
            underlying_methods=("upsert_learning",),
        )
    )

    def _local_expand_tool_result_handler(args: dict[str, Any]) -> dict[str, Any]:
        from soclens.agent.orchestrator.spill_cache import get_active_spill_cache

        call_id = str(args.get("call_id") or "").strip()
        if not call_id:
            return {"ok": False, "error": "call_id is required."}
        cache = get_active_spill_cache()
        if cache is None:
            return {"ok": False, "error": "No active run spill cache is available."}
        filter_text = str(args.get("filter_text") or "").strip()
        try:
            offset = int(args.get("offset") or 0)
        except (TypeError, ValueError):
            offset = 0
        try:
            limit = int(args.get("limit") or 25)
        except (TypeError, ValueError):
            limit = 25
        return cache.expand(call_id, filter_text=filter_text, offset=offset, limit=limit)

    registry.register(
        ReadOnlyToolSpec(
            name="local_expand_tool_result",
            source_category=SOURCE_CATEGORY_LOCAL,
            description=(
                "Expand omitted or compacted rows from an earlier tool call in this run using call_id, "
                "optional filter_text, offset, and limit (strictly in-memory local run cache)."
            ),
            parameters_schema={
                "type": "object",
                "properties": {
                    "call_id": {"type": "string"},
                    "filter_text": {"type": "string"},
                    "offset": {"type": "integer"},
                    "limit": {"type": "integer"},
                },
                "required": ["call_id"],
            },
            handler=_local_expand_tool_result_handler,
            underlying_methods=("spill_cache.expand",),
        )
    )
