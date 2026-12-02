"""SOC learning data models, constants, and normalization helpers."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    pass


VALID_LEARNING_CATEGORIES: tuple[str, ...] = (
    "environment_fact",
    "playbook",
    "escalation_rule",
    "benign_tool",
    "watchlist",
    "takeaway",
)
VALID_LEARNING_SOURCES: tuple[str, ...] = (
    "base_seed",
    "passive_discovery",
    "manual_learn",
    "ai_takeaway",
)
VALID_LEARNING_STATUSES: tuple[str, ...] = (
    "pending",
    "active",
    "rolled_back",
    "blocked",
)

_QUERY_TOKEN_RE = re.compile(r"[a-z0-9_.-]{2,}")
_MD_HEADING_RE = re.compile(r"^\s{0,3}#+\s+(.+?)\s*$")


@dataclass
class SOCLearningEntry:
    """Single persisted SOC knowledge, playbook, or passively learned fact."""

    id: str
    fingerprint: str
    category: str
    title: str
    content: str
    source: str
    status: str
    confidence: float = 1.0
    seen_count: int = 1
    use_count: int = 0
    pinned: bool = False
    tags: list[str] = field(default_factory=list)
    tenant_id: str = ""
    tenant_field: str = ""
    tenant_scope: str = "unmapped"
    created_by: str = ""
    created_at: float = 0.0
    updated_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Serialize entry into a JSON-safe dictionary."""
        return {
            "id": self.id,
            "fingerprint": self.fingerprint,
            "category": self.category,
            "title": self.title,
            "content": self.content,
            "source": self.source,
            "status": self.status,
            "confidence": float(self.confidence),
            "seen_count": int(self.seen_count),
            "use_count": int(self.use_count),
            "pinned": bool(self.pinned),
            "tags": list(self.tags),
            "tenant_id": self.tenant_id,
            "tenant_field": self.tenant_field,
            "tenant_scope": self.tenant_scope,
            "created_by": self.created_by,
            "created_at": float(self.created_at),
            "updated_at": float(self.updated_at),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> SOCLearningEntry:
        """Construct ``SOCLearningEntry`` from a storage mapping."""
        raw_tags = raw.get("tags")
        tags = [str(t) for t in raw_tags] if isinstance(raw_tags, Sequence) and not isinstance(raw_tags, (str, bytes)) else []
        raw_tid = str(raw.get("tenant_id") or "").strip()
        raw_tfield = str(raw.get("tenant_field") or "").strip()
        raw_tscope = str(raw.get("tenant_scope") or "").strip().lower()
        if raw_tid:
            eff_scope = "tenant"
        elif raw_tscope in ("global", "tenant", "unmapped"):
            eff_scope = raw_tscope
        else:
            eff_scope = "unmapped"
        return cls(
            id=str(raw.get("id") or ""),
            fingerprint=str(raw.get("fingerprint") or ""),
            category=str(raw.get("category") or "environment_fact"),
            title=str(raw.get("title") or ""),
            content=str(raw.get("content") or ""),
            source=str(raw.get("source") or "manual_learn"),
            status=str(raw.get("status") or "active"),
            confidence=float(raw.get("confidence", 1.0)),
            seen_count=int(raw.get("seen_count", 1)),
            use_count=int(raw.get("use_count", 0)),
            pinned=bool(raw.get("pinned", False)),
            tags=tags,
            tenant_id=raw_tid,
            tenant_field=raw_tfield,
            tenant_scope=eff_scope,
            created_by=str(raw.get("created_by") or ""),
            created_at=float(raw.get("created_at", 0.0)),
            updated_at=float(raw.get("updated_at", 0.0)),
        )


def _compute_fingerprint(category: str, key: str) -> str:
    return hashlib.sha256(f"{category}:{key.strip().lower()}".encode()).hexdigest()[:32]


def _normalize_category(category: str | None) -> str:
    clean = str(category or "environment_fact").strip().lower()
    if clean in VALID_LEARNING_CATEGORIES:
        return clean
    return "environment_fact"


def _clamp_confidence(value: Any, default: float = 0.75) -> float:
    if isinstance(value, bool):
        return default
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    return max(0.0, min(1.0, num))


def _flatten_strings(obj: Any, *, limit: int = 4000) -> str:
    parts: list[str] = []

    def _walk(val: Any) -> None:
        if sum(len(p) for p in parts) >= limit:
            return
        if isinstance(val, str):
            clean = val.strip()
            if clean:
                parts.append(clean)
        elif isinstance(val, Mapping):
            for v in val.values():
                _walk(v)
        elif isinstance(val, Sequence) and not isinstance(val, (bytes, bytearray)):
            for item in val:
                _walk(item)

    _walk(obj)
    return "\n".join(parts)[:limit]
