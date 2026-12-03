"""Hermes/GEPA Reflective Post-Run Query Curator (including isolated ephemeral Copilot Direct Line)."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from typing import Any

from pydantic import BaseModel, Field

from soclens.agent.audit import redact_sensitive_data
from soclens.agent.guards import PromptAndSecretGuard
from soclens.core_config.config import COPILOT_LLM_PROVIDERS
from soclens.llm_runtime import LocalLLMClient


class QueryStrategyProposal(BaseModel):
    """Pydantic-validated query optimization strategy."""

    connector: str = "splunk"
    target_scope: str = Field(..., min_length=1, max_length=256)
    title: str = Field(..., min_length=3, max_length=240)
    before_query: str = ""
    after_query: str = Field(..., min_length=3, max_length=2000)
    rationale: str = Field(default="", max_length=2000)
    recommended_slice_seconds: int | None = Field(default=None, ge=10, le=86400)
    tenant_id: str = ""


def spawn_ephemeral_reflection_client(llm_client: Any) -> tuple[Any, bool]:
    """Create a fresh disposable ``LocalLLMClient`` with ``conversation_id=None`` for Copilot.

    Returns ``(client, owns_client)``. For non-Copilot stateless providers, returns
    ``(llm_client, False)`` directly.
    """
    if llm_client is None:
        return None, False
    prov = str(getattr(llm_client, "provider", "") or getattr(getattr(llm_client, "config", None), "provider", "") or "").strip().lower()
    is_cp = (prov in COPILOT_LLM_PROVIDERS) or bool(getattr(llm_client, "is_copilot_provider", False))
    if not is_cp:
        return llm_client, False
    cfg = getattr(llm_client, "config", None)
    if cfg is not None and isinstance(llm_client, LocalLLMClient):
        ephemeral = LocalLLMClient(cfg)
        ephemeral._initial_conversation_id = None  # type: ignore[attr-defined]
        ephemeral._initial_conversation_token = None  # type: ignore[attr-defined]
        ephemeral._initial_watermark = None  # type: ignore[attr-defined]
        tr = getattr(ephemeral, "_copilot_transport", None)
        if tr is not None:
            tr.conversation_id = None
        return ephemeral, True
    # Fallback for mock Copilot clients in tests
    if callable(getattr(llm_client, "clone_ephemeral", None)):
        return llm_client.clone_ephemeral(), True
    return llm_client, False


class QueryCurator:
    """Reflective post-run & on-demand optimizer producing ``query_strategy`` learnings."""

    def __init__(
        self,
        storage: Any,
        *,
        learning_manager: Any | None = None,
    ) -> None:
        self._storage = storage
        self._learning_manager = learning_manager
        self._guard = PromptAndSecretGuard()

    def _find_candidates_from_telemetry(self, *, tenant_id: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        if self._storage is None or not callable(getattr(self._storage, "list_query_telemetry", None)):
            return []
        rows = self._storage.list_query_telemetry(tenant_id=tenant_id, limit=limit)
        if not rows:
            return []
        slow_or_failed = [
            r
            for r in rows
            if (not r.get("ok")) or r.get("timed_out") or float(r.get("duration_ms") or 0.0) >= 3000.0 or int(r.get("scan_count") or 0) >= 50000
        ]
        if not slow_or_failed:
            sorted_durs = sorted(rows, key=lambda x: float(x.get("duration_ms") or 0.0), reverse=True)
            slow_or_failed = sorted_durs[: max(1, len(sorted_durs) // 10)]
        return slow_or_failed[:5]

    @staticmethod
    def _heuristic_proposal(row: Mapping[str, Any]) -> QueryStrategyProposal:
        conn = str(row.get("connector") or "splunk")
        scope = str(row.get("target_scope") or "splunk_general")
        raw_q = str(row.get("query_preview") or "").strip()
        after_q = raw_q
        slice_sec: int | None = 300
        rationale_parts: list[str] = []
        if "index=*" in raw_q.replace(" ", "").lower() and scope.startswith("index="):
            after_q = re.sub(r"index\s*=\s*\*", scope, after_q, flags=re.IGNORECASE)
            rationale_parts.append(f"Replace wildcard index=* with concrete {scope}.")
        if conn in ("splunk", "splunk_es") and "| tstats" not in after_q.lower():
            rationale_parts.append("Use | tstats summariesonly=t or 300s windowed slices to reduce scan_count.")
        if row.get("timed_out"):
            slice_sec = 30
            rationale_parts.append("Query timed out; slice window into 30s sub-windows.")
        return QueryStrategyProposal(
            connector=conn,
            target_scope=scope,
            title=f"Optimize {conn} query on {scope}",
            before_query=raw_q,
            after_query=after_q or f"search {scope}",
            rationale=" ".join(rationale_parts) or "Scope query to concrete index/sourcetype and bounded slices.",
            recommended_slice_seconds=slice_sec,
            tenant_id=str(row.get("tenant_id") or ""),
        )

    def _reflect_with_llm(self, row: Mapping[str, Any], llm_client: Any) -> QueryStrategyProposal | None:
        if llm_client is None or not callable(getattr(llm_client, "chat", None)):
            return None
        eph_client, owns = spawn_ephemeral_reflection_client(llm_client)
        try:
            prompt = (
                "Analyze this slow/failed read-only SOC query telemetry and return strict JSON with keys: "
                "connector, target_scope, title, before_query, after_query, rationale, recommended_slice_seconds.\n"
                f"Telemetry: {json.dumps(redact_sensitive_data(dict(row), preserve_env_var_refs=True), default=str)}"
            )
            resp = eph_client.chat(
                [{"role": "user", "content": prompt}],
                system_prompt="You are a Splunk/SIEM query optimizer. Output strict JSON only.",
            )
            raw_txt = str(resp.get("content") or "").strip()
            match = re.search(r"\{[\s\S]*\}", raw_txt)
            if not match:
                return None
            data = json.loads(match.group(0))
            return QueryStrategyProposal.model_validate(data)
        except Exception:
            return None
        finally:
            if owns and eph_client is not None and callable(getattr(eph_client, "close", None)):
                try:
                    eph_client.close()
                except Exception:
                    pass

    def curate_from_telemetry(
        self,
        *,
        llm_client: Any = None,
        learning_mode: str = "manual",
        tenant_id: str | None = None,
        kill_switch_fn: Callable[[], bool] | None = None,
    ) -> list[dict[str, Any]]:
        """Diagnose slow/failed queries and upsert ``query_strategy`` learnings."""
        if kill_switch_fn is not None and kill_switch_fn():
            return []
        candidates = self._find_candidates_from_telemetry(tenant_id=tenant_id)
        if not candidates or self._storage is None:
            return []

        status = "active" if str(learning_mode).strip().lower() == "auto" else "pending"
        saved_entries: list[dict[str, Any]] = []
        for row in candidates:
            if kill_switch_fn is not None and kill_switch_fn():
                break
            prop = self._reflect_with_llm(row, llm_client) or self._heuristic_proposal(row)
            content = (
                f"Scope: {prop.target_scope} | Strategy: {prop.rationale}\n"
                f"Before: {prop.before_query}\nAfter: {prop.after_query}"
            )
            safe_content = str(redact_sensitive_data(content, preserve_env_var_refs=True))
            guard = self._guard.scan_candidate(safe_content)
            if not guard.allowed:
                continue

            fp = f"qstrat:{prop.connector}:{prop.target_scope}".lower()[:128]
            existing = self._storage.get_learning_by_fingerprint(fp)
            if existing is not None and bool(existing.get("locked", False)):
                continue

            run_id = str(row.get("run_id") or "")
            prev_runs = list((existing.get("metadata") or {}).get("provenance_run_ids") or []) if existing else []
            if run_id and run_id not in prev_runs:
                prev_runs.append(run_id)

            saved = self._storage.upsert_learning(
                entry_id=existing["id"] if existing else None,
                fingerprint=fp,
                category="query_strategy",
                title=prop.title,
                content=safe_content,
                source="ai_takeaway",
                status=status,
                confidence=0.85,
                tenant_id=prop.tenant_id or str(row.get("tenant_id") or ""),
                tenant_field="tenant" if (prop.tenant_id or row.get("tenant_id")) else "",
                tags=["query_strategy", prop.connector, prop.target_scope],
                metadata={
                    "connector": prop.connector,
                    "target_scope": prop.target_scope,
                    "before_query": str(redact_sensitive_data(prop.before_query, preserve_env_var_refs=True)),
                    "after_query": str(redact_sensitive_data(prop.after_query, preserve_env_var_refs=True)),
                    "recommended_slice_seconds": prop.recommended_slice_seconds,
                    "provenance_run_ids": prev_runs[-10:],
                },
                dedupe_by_fingerprint=True,
            )
            saved_entries.append(saved)
        return saved_entries
