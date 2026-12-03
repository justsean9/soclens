"""Protocol and Pydantic schemas for SOCLens 4-tier memory providers."""

from __future__ import annotations

from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, Field

MemoryTier = Literal["world_facts", "experiences", "observations", "mental_models"]


class MemoryEpisode(BaseModel):
    """Sanitized episode payload retained into the 4-tier SOC memory store."""

    run_id: str = ""
    event_key: str = ""
    tenant_id: str = ""
    tenant_field: str = ""
    category: str = "takeaway"
    title: str = ""
    content: str = ""
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    source: str = "ai_takeaway"
    status: str = "pending"
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)


class MemoryTierItem(BaseModel):
    """Single recalled memory entry tagged with its biomimetic tier."""

    tier: MemoryTier
    id: str = ""
    title: str = ""
    content: str = ""
    tenant_id: str = ""
    score: float = 0.0
    metadata: dict[str, Any] = Field(default_factory=dict)


class MemoryRecallResult(BaseModel):
    """Token-bounded recall response across all 4 memory tiers."""

    provider: str = "native_hybrid"
    query: str = ""
    tenant_id: str = ""
    max_tokens: int = 2500
    tokens_used: int = 0
    items: list[MemoryTierItem] = Field(default_factory=list)
    context_markdown: str = ""


class MemoryHealthStatus(BaseModel):
    """Health and capability summary for the active memory provider."""

    provider: str = "native_hybrid"
    ok: bool = True
    dialect: str = "sqlite"
    fts_ready: bool = True
    vector_ready: bool = False
    graph_ready: bool = False
    detail: str = ""


@runtime_checkable
class MemoryProviderProtocol(Protocol):
    """Protocol implemented by SOCLens memory providers."""

    provider_id: str

    def retain_episode(
        self,
        episode: MemoryEpisode,
        *,
        kill_switch_active: bool = False,
        local_db_isolated: bool = False,
    ) -> dict[str, Any]:
        """Persist a sanitized episode into the memory store."""
        ...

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
        """Recall relevant 4-tier context bounded by exact tiktoken budget."""
        ...

    def reflect_models(
        self,
        *,
        tenant_id: str = "",
        limit: int = 20,
    ) -> list[MemoryTierItem]:
        """Synthesize standing mental models from high-confidence observations."""
        ...

    def health_check(self) -> MemoryHealthStatus:
        """Report provider and index readiness."""
        ...
