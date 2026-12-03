"""PersonaManager: seeding, CRUD, Markdown import/export, and fail-closed policy intersection."""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from soclens.agent.guards import PromptAndSecretGuard
from soclens.agent.personas.models import SOCPersona
from soclens.agent.personas.seeds import BUILTIN_PERSONA_SEEDS, get_builtin_seed
from soclens.agent.policy import AIPolicyConfig
from soclens.agent.tools import ReadOnlyToolSpec


class PersonaManager:
    """Manages configurable SOC personas backed by ``StorageManager``."""

    def __init__(
        self,
        storage: Any | Callable[[], Any | None] | None = None,
    ) -> None:
        self._storage_ref = storage
        self._guard = PromptAndSecretGuard()
        self._lock = threading.RLock()
        self._seeded_profiles: set[str] = set()

    def _resolve_storage(self) -> Any | None:
        if self._storage_ref is None:
            return None
        if callable(self._storage_ref) and not hasattr(self._storage_ref, "list_personas"):
            try:
                return self._storage_ref()
            except Exception:
                return None
        return self._storage_ref

    def ensure_seeded(self, *, profile_name: str | None = None) -> None:
        """Seed built-in personas once per profile without overwriting analyst edits."""
        stor = self._resolve_storage()
        if stor is None or not callable(getattr(stor, "upsert_persona", None)):
            return
        prof = str(profile_name or getattr(getattr(stor, "config", None), "profile_name", "") or "default").strip() or "default"
        with self._lock:
            if prof in self._seeded_profiles:
                return
            for seed in BUILTIN_PERSONA_SEEDS:
                stor.upsert_persona(
                    seed.model_dump(),
                    profile_name=prof,
                    preserve_existing_if_builtin=True,
                )
            self._seeded_profiles.add(prof)

    def list_personas(
        self,
        *,
        profile_name: str | None = None,
        enabled_only: bool = False,
    ) -> list[SOCPersona]:
        stor = self._resolve_storage()
        if stor is None:
            seeds = list(BUILTIN_PERSONA_SEEDS)
            return [s for s in seeds if s.enabled] if enabled_only else seeds
        self.ensure_seeded(profile_name=profile_name)
        rows = stor.list_personas(profile_name=profile_name, enabled_only=enabled_only)
        return [SOCPersona.model_validate(r) for r in rows]

    def get_persona(
        self,
        persona_id: str | None,
        *,
        profile_name: str | None = None,
    ) -> SOCPersona | None:
        clean_id = str(persona_id or "").strip().lower()
        if not clean_id:
            return None
        stor = self._resolve_storage()
        if stor is None:
            return get_builtin_seed(clean_id)
        self.ensure_seeded(profile_name=profile_name)
        row = stor.get_persona(clean_id, profile_name=profile_name)
        return SOCPersona.model_validate(row) if row is not None else None

    def get_default_persona(self, *, profile_name: str | None = None) -> SOCPersona:
        personas = self.list_personas(profile_name=profile_name, enabled_only=True)
        for p in personas:
            if p.is_default:
                return p
        return personas[0] if personas else BUILTIN_PERSONA_SEEDS[0]

    def upsert_persona(
        self,
        payload: Mapping[str, Any] | SOCPersona,
        *,
        profile_name: str | None = None,
        actor: str = "",
    ) -> SOCPersona:
        model = payload if isinstance(payload, SOCPersona) else SOCPersona.model_validate(dict(payload))
        combined = f"{model.display_name}\n{model.identity_prompt}\n{model.investigation_rules}"
        scan = self._guard.scan_candidate(combined)
        if not scan.allowed:
            raise ValueError(f"Persona content blocked by security guard: {'; '.join(scan.blocked_reasons)}")
        data = model.model_dump()
        if actor:
            data["created_by"] = actor[:128]
        stor = self._resolve_storage()
        if stor is None:
            return model
        self.ensure_seeded(profile_name=profile_name)
        saved = stor.upsert_persona(data, profile_name=profile_name)
        return SOCPersona.model_validate(saved)

    def delete_persona(self, persona_id: str, *, profile_name: str | None = None) -> bool:
        clean_id = str(persona_id or "").strip().lower()
        existing = self.get_persona(clean_id, profile_name=profile_name)
        if existing is None:
            return False
        if existing.is_builtin:
            raise ValueError("Built-in personas cannot be deleted; disable or reset them instead.")
        stor = self._resolve_storage()
        if stor is None:
            return False
        return bool(stor.delete_persona(clean_id, profile_name=profile_name))

    def reset_builtin(self, persona_id: str, *, profile_name: str | None = None) -> SOCPersona:
        seed = get_builtin_seed(persona_id)
        if seed is None:
            raise ValueError(f"'{persona_id}' is not a built-in persona.")
        stor = self._resolve_storage()
        if stor is None:
            return seed
        saved = stor.upsert_persona(seed.model_dump(), profile_name=profile_name)
        return SOCPersona.model_validate(saved)

    def import_markdown(
        self,
        raw_markdown: str,
        *,
        fallback_id: str = "",
        profile_name: str | None = None,
        actor: str = "",
    ) -> SOCPersona:
        persona = SOCPersona.from_frontmatter_markdown(
            raw_markdown,
            fallback_id=fallback_id,
            created_by=actor,
        )
        return self.upsert_persona(persona, profile_name=profile_name, actor=actor)

    def export_markdown(
        self,
        persona_id: str,
        *,
        profile_name: str | None = None,
    ) -> str:
        persona = self.get_persona(persona_id, profile_name=profile_name)
        if persona is None:
            raise KeyError(f"Persona '{persona_id}' not found.")
        return persona.to_frontmatter_markdown()

    @staticmethod
    def resolve_effective_tools(
        policy_permitted: Sequence[ReadOnlyToolSpec],
        persona: SOCPersona | None,
    ) -> list[ReadOnlyToolSpec]:
        """Intersect policy-permitted tools with ``persona.allowed_tools`` (policy always wins)."""
        if persona is None or not persona.allowed_tools:
            return list(policy_permitted)
        allowed_set = {t.strip() for t in persona.allowed_tools if t.strip()}
        return [spec for spec in policy_permitted if spec.name in allowed_set]

    @staticmethod
    def resolve_effective_max_steps(
        policy: AIPolicyConfig,
        persona: SOCPersona | None,
    ) -> int:
        """Clamp persona max_tool_steps by policy.max_tool_steps (policy cap always wins)."""
        policy_cap = int(getattr(policy, "max_tool_steps", 50) or 50)
        if persona is not None and persona.max_tool_steps is not None:
            return max(1, min(policy_cap, int(persona.max_tool_steps)))
        return policy_cap
