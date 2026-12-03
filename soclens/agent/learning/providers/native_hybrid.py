"""Native hybrid 4-tier SOC memory provider (FTS5/GIN + rustworkx + tiktoken)."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from soclens.agent.audit import redact_sensitive_data
from soclens.agent.learning.providers.base import (
    MemoryEpisode,
    MemoryHealthStatus,
    MemoryRecallResult,
    MemoryTierItem,
)
from soclens.llm_runtime.token_budget import (
    count_tokens,
    resolve_recall_token_budget,
    truncate_to_tokens,
)


class NativeHybridMemoryProvider:
    """Default zero-external-server memory provider over SOCLens SQL + rustworkx."""

    provider_id: str = "native_hybrid"

    def __init__(
        self,
        storage: Any | Callable[[], Any | None] | None = None,
        *,
        graph_engine: Any | Callable[[], Any | None] | None = None,
    ) -> None:
        self._storage_ref = storage
        self._graph_ref = graph_engine

    def _resolve_storage(self) -> Any | None:
        if self._storage_ref is None:
            return None
        if callable(self._storage_ref) and not hasattr(self._storage_ref, "list_learnings"):
            try:
                return self._storage_ref()
            except Exception:
                return None
        return self._storage_ref

    def _resolve_graph(self) -> Any | None:
        if self._graph_ref is None:
            return None
        if callable(self._graph_ref) and not hasattr(self._graph_ref, "neighborhood"):
            try:
                return self._graph_ref()
            except Exception:
                return None
        return self._graph_ref

    @staticmethod
    def _sanitize_text(value: str) -> str:
        if not value:
            return ""
        return str(redact_sensitive_data(value, preserve_env_var_refs=True)).strip()

    @staticmethod
    def _is_tenant_allowed(entry_tid: str, entry_scope: str, requested_tid: str) -> bool:
        clean_req = (requested_tid or "").strip().lower()
        clean_ent = (entry_tid or "").strip().lower()
        clean_scope = (entry_scope or "").strip().lower()
        if not clean_req:
            return True
        if not clean_ent:
            return clean_scope in ("global", "base_seed", "unmapped", "")
        return clean_ent == clean_req

    def retain_episode(
        self,
        episode: MemoryEpisode,
        *,
        kill_switch_active: bool = False,
        local_db_isolated: bool = False,
    ) -> dict[str, Any]:
        """Persist a redacted episode into ``soc_learnings``."""
        if kill_switch_active or local_db_isolated:
            return {"ok": False, "skipped": True, "reason": "kill_switch_or_isolated"}
        stor = self._resolve_storage()
        if stor is None or not callable(getattr(stor, "upsert_learning", None)):
            return {"ok": False, "skipped": True, "reason": "storage_unavailable"}

        clean_title = self._sanitize_text(episode.title)[:240]
        clean_content = self._sanitize_text(episode.content)
        if not clean_content:
            return {"ok": False, "skipped": True, "reason": "empty_content"}

        clean_tags = [self._sanitize_text(t) for t in episode.tags if self._sanitize_text(t)]
        clean_meta = redact_sensitive_data(dict(episode.metadata), preserve_env_var_refs=True)
        if not isinstance(clean_meta, Mapping):
            clean_meta = {}
        saved = stor.upsert_learning(
            category=episode.category,
            title=clean_title,
            content=clean_content,
            source=episode.source,
            status=episode.status,
            confidence=episode.confidence,
            tags=clean_tags,
            tenant_id=self._sanitize_text(episode.tenant_id),
            tenant_field=self._sanitize_text(episode.tenant_field),
            metadata=dict(clean_meta),
            dedupe_by_fingerprint=True,
        )
        return {"ok": True, "entry": saved}

    def recall_context(
        self,
        query: str,
        *,
        tenant_id: str = "",
        is_copilot: bool = False,
        max_tokens: int | None = None,
        kill_switch_active: bool = False,
        local_db_isolated: bool = False,
    ) -> MemoryRecallResult:
        """Recall 4-tier SOC memory bounded strictly by ``tiktoken`` token budget."""
        budget = (
            max(64, int(max_tokens))
            if max_tokens is not None
            else resolve_recall_token_budget(is_copilot=is_copilot)
        )
        clean_q = self._sanitize_text(query)
        clean_tid = (tenant_id or "").strip()
        if kill_switch_active or local_db_isolated:
            return MemoryRecallResult(
                provider=self.provider_id,
                query=clean_q,
                tenant_id=clean_tid,
                max_tokens=budget,
                tokens_used=0,
                items=[],
                context_markdown="",
            )

        stor = self._resolve_storage()
        graph = self._resolve_graph()
        candidates: list[MemoryTierItem] = []

        if stor is not None:
            # Tier 4 (Mental Models) + Tier 3 (Observations) + Tier 1 (World Facts)
            rows: Sequence[Mapping[str, Any]] = ()
            if clean_q and callable(getattr(stor, "search_learnings", None)):
                try:
                    rows = stor.search_learnings(clean_q, status="active", limit=20)
                except Exception:
                    rows = ()
            if not rows and callable(getattr(stor, "list_learnings", None)):
                try:
                    rows = stor.list_learnings(status="active", limit=15)
                except Exception:
                    rows = ()

            for row in rows:
                if not isinstance(row, Mapping):
                    continue
                ent_tid = str(row.get("tenant_id") or "")
                ent_scope = str(row.get("tenant_scope") or "")
                if not self._is_tenant_allowed(ent_tid, ent_scope, clean_tid):
                    continue
                cat = str(row.get("category") or "environment_fact")
                if cat == "standing_model":
                    tier = "mental_models"
                elif cat in ("benign_tool", "takeaway", "query_strategy"):
                    tier = "observations"
                else:
                    tier = "world_facts"
                candidates.append(
                    MemoryTierItem(
                        tier=tier,  # type: ignore[arg-type]
                        id=str(row.get("id") or ""),
                        title=self._sanitize_text(str(row.get("title") or "")),
                        content=self._sanitize_text(str(row.get("content") or "")),
                        tenant_id=ent_tid,
                        score=float(row.get("confidence") or 0.75),
                        metadata={"category": cat, "pinned": bool(row.get("pinned"))},
                    )
                )

            # Tier 2 (Experiences): recent query telemetry highlights if available
            if callable(getattr(stor, "list_query_telemetry", None)):
                try:
                    telem_rows = stor.list_query_telemetry(
                        tenant_id=clean_tid or None, limit=5
                    )
                except Exception:
                    telem_rows = ()
                for trow in telem_rows:
                    if not isinstance(trow, Mapping):
                        continue
                    scope = str(trow.get("target_scope") or trow.get("connector") or "")
                    strat = str(trow.get("strategy") or "monolithic")
                    dur = float(trow.get("duration_ms") or 0.0)
                    candidates.append(
                        MemoryTierItem(
                            tier="experiences",
                            id=f"telem:{trow.get('id', '')}",
                            title=f"{trow.get('tool_name', 'query')} ({scope})",
                            content=f"strategy={strat}, duration_ms={dur:.0f}, results={trow.get('result_count', 0)}",
                            tenant_id=str(trow.get("tenant_id") or ""),
                            score=0.5,
                        )
                    )

        # Tier 1 Graph expansion when rustworkx graph engine is wired
        if graph is not None and clean_q and callable(getattr(graph, "neighborhood", None)):
            try:
                hood = graph.neighborhood(
                    [tok for tok in clean_q.split()[:4] if len(tok) >= 3],
                    max_hops=1,
                    tenant_id=clean_tid or None,
                )
                for node in (hood.get("nodes") or [])[:6] if isinstance(hood, Mapping) else ():
                    candidates.append(
                        MemoryTierItem(
                            tier="world_facts",
                            id=str(node.get("entity_id") or ""),
                            title=f"{node.get('entity_type', 'entity')}: {node.get('canonical_name', '')}",
                            content=self._sanitize_text(str(node.get("summary") or "")),
                            tenant_id=str(node.get("tenant_id") or ""),
                            score=float(node.get("confidence") or 0.8),
                        )
                    )
            except Exception:
                pass

        # Assemble markdown strictly within exact tiktoken budget
        selected: list[MemoryTierItem] = []
        lines: list[str] = []
        tokens_used = 0
        for item in candidates:
            line = f"- [{item.tier}] {item.title}: {item.content}".strip()
            line_tok = count_tokens(line)
            if tokens_used + line_tok > budget:
                remaining = budget - tokens_used
                if remaining >= 24 and not selected:
                    clipped = truncate_to_tokens(line, remaining)
                    if clipped:
                        lines.append(clipped)
                        selected.append(item)
                        tokens_used += count_tokens(clipped)
                break
            lines.append(line)
            selected.append(item)
            tokens_used += line_tok

        md = "\n".join(lines)
        return MemoryRecallResult(
            provider=self.provider_id,
            query=clean_q,
            tenant_id=clean_tid,
            max_tokens=budget,
            tokens_used=count_tokens(md) if md else 0,
            items=selected,
            context_markdown=md,
        )

    def reflect_models(
        self,
        *,
        tenant_id: str = "",
        limit: int = 20,
    ) -> list[MemoryTierItem]:
        """Return active standing mental models (or top observations) for ``tenant_id``."""
        stor = self._resolve_storage()
        if stor is None or not callable(getattr(stor, "list_learnings", None)):
            return []
        try:
            rows = stor.list_learnings(status="active", category="standing_model", limit=limit)
        except Exception:
            rows = []
        out: list[MemoryTierItem] = []
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            ent_tid = str(row.get("tenant_id") or "")
            if not self._is_tenant_allowed(ent_tid, str(row.get("tenant_scope") or ""), tenant_id):
                continue
            out.append(
                MemoryTierItem(
                    tier="mental_models",
                    id=str(row.get("id") or ""),
                    title=self._sanitize_text(str(row.get("title") or "")),
                    content=self._sanitize_text(str(row.get("content") or "")),
                    tenant_id=ent_tid,
                    score=float(row.get("confidence") or 1.0),
                )
            )
        return out

    def health_check(self) -> MemoryHealthStatus:
        """Report native hybrid storage, FTS, vector, and graph readiness."""
        stor = self._resolve_storage()
        dialect = str(getattr(stor, "_dialect", "sqlite") or "sqlite")
        vector_ready = False
        try:
            if dialect == "sqlite":
                import sqlite_vec  # type: ignore[import-untyped]  # noqa: F401

                vector_ready = True
            elif dialect == "postgres":
                import pgvector  # noqa: F401

                vector_ready = True
        except ImportError:
            vector_ready = False
        graph_ready = self._resolve_graph() is not None
        return MemoryHealthStatus(
            provider=self.provider_id,
            ok=stor is not None,
            dialect=dialect,
            fts_ready=True,
            vector_ready=vector_ready,
            graph_ready=graph_ready,
            detail="Native SQL FTS5/GIN + rustworkx + tiktoken memory active",
        )
