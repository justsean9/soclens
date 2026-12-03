"""StorageManager domain repository mixin: PersonasRepoMixin."""

from __future__ import annotations

import json
import time
from collections.abc import Mapping, Sequence
from typing import Any

from sqlalchemy import delete, insert, select, update
from sqlalchemy.orm import Session

from soclens.agent.audit import redact_sensitive_data
from soclens.storage_repos.ai_runs_repo import AIRunsRepoMixin
from soclens.storage_repos.migrations import emit_postgres_sync_notify
from soclens.storage_repos.tables import soc_personas_table


class PersonasRepoMixin(AIRunsRepoMixin):
    """CRUD and default-persona management for ``soc_personas``."""

    @staticmethod
    def _row_to_persona_dict(row: Mapping[Any, Any]) -> dict[str, Any]:
        try:
            allowed_tools = json.loads(row.get("allowed_tools_json") or "[]")
        except ValueError:
            allowed_tools = []
        return {
            "id": str(row.get("id") or ""),
            "profile_name": str(row.get("profile_name") or "default"),
            "display_name": str(row.get("display_name") or ""),
            "badge_text": str(row.get("badge_text") or "SOC"),
            "accent_color": str(row.get("accent_color") or "#2f81f7"),
            "description": str(row.get("description") or ""),
            "identity_prompt": str(row.get("identity_prompt") or ""),
            "investigation_rules": str(row.get("investigation_rules") or ""),
            "allowed_tools": [str(t) for t in allowed_tools] if isinstance(allowed_tools, list) else [],
            "preferred_provider": str(row.get("preferred_provider") or ""),
            "preferred_model": str(row.get("preferred_model") or ""),
            "temperature": float(row["temperature"]) if row.get("temperature") is not None else None,
            "reasoning_effort": str(row.get("reasoning_effort") or ""),
            "max_tool_steps": int(row["max_tool_steps"]) if row.get("max_tool_steps") is not None else None,
            "untrusted_strict_mode": bool(row.get("untrusted_strict_mode", False)),
            "is_builtin": bool(row.get("is_builtin", False)),
            "is_default": bool(row.get("is_default", False)),
            "enabled": bool(row.get("enabled", True)),
            "created_by": str(row.get("created_by") or ""),
            "created_at": float(row.get("created_at") or 0.0),
            "updated_at": float(row.get("updated_at") or 0.0),
        }

    def list_personas(
        self,
        *,
        profile_name: str | None = None,
        enabled_only: bool = False,
    ) -> list[dict[str, Any]]:
        """List personas for ``profile_name``, ordered default-first then built-in."""
        self._ensure_ready()
        prof = self._effective_profile(profile_name)
        with self.session() as sess:
            stmt = select(soc_personas_table).where(soc_personas_table.c.profile_name == prof)
            if enabled_only:
                stmt = stmt.where(soc_personas_table.c.enabled.is_(True))
            stmt = stmt.order_by(
                soc_personas_table.c.is_default.desc(),
                soc_personas_table.c.is_builtin.desc(),
                soc_personas_table.c.display_name.asc(),
            )
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_persona_dict(r) for r in rows]

    def get_persona(
        self,
        persona_id: str,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any] | None:
        """Fetch a single persona by ``id`` and ``profile_name``."""
        clean_id = str(persona_id or "").strip()[:128]
        if not clean_id:
            return None
        self._ensure_ready()
        prof = self._effective_profile(profile_name)
        with self.session() as sess:
            row = (
                sess.execute(
                    select(soc_personas_table).where(
                        soc_personas_table.c.id == clean_id,
                        soc_personas_table.c.profile_name == prof,
                    )
                )
                .mappings()
                .first()
            )
        return self._row_to_persona_dict(row) if row is not None else None

    def upsert_persona(
        self,
        payload: Mapping[str, Any],
        *,
        profile_name: str | None = None,
        preserve_existing_if_builtin: bool = False,
    ) -> dict[str, Any]:
        """Insert or update a SOC persona."""
        self._ensure_ready()
        clean_id = str(payload.get("id") or "").strip()[:128]
        if not clean_id:
            raise ValueError("Persona id is required.")
        prof = self._effective_profile(profile_name or payload.get("profile_name"))
        now = time.time()

        def _clean_str(key: str, default: str = "", limit: int = 0) -> str:
            raw = str(payload.get(key) if payload.get(key) is not None else default)
            red = str(redact_sensitive_data(raw, preserve_env_var_refs=True)).strip()
            return red[:limit] if limit > 0 else red

        raw_tools = payload.get("allowed_tools") or []
        tools_list = (
            [str(t).strip() for t in raw_tools if str(t).strip()]
            if isinstance(raw_tools, Sequence) and not isinstance(raw_tools, (str, bytes))
            else []
        )
        temp_val = payload.get("temperature")
        eff_temp = float(temp_val) if temp_val is not None and temp_val != "" else None
        steps_val = payload.get("max_tool_steps")
        eff_steps = int(steps_val) if steps_val is not None and steps_val != "" else None

        def _tx(sess: Session) -> dict[str, Any]:
            existing = (
                sess.execute(
                    select(soc_personas_table).where(
                        soc_personas_table.c.id == clean_id,
                        soc_personas_table.c.profile_name == prof,
                    )
                )
                .mappings()
                .first()
            )
            if existing is not None and preserve_existing_if_builtin:
                return self._row_to_persona_dict(existing)

            is_def = bool(payload.get("is_default", False))
            if is_def:
                sess.execute(
                    update(soc_personas_table)
                    .where(soc_personas_table.c.profile_name == prof)
                    .values(is_default=False)
                )

            values = {
                "display_name": _clean_str("display_name", clean_id, 128) or clean_id,
                "badge_text": (_clean_str("badge_text", "SOC", 16) or "SOC")[:16],
                "accent_color": (_clean_str("accent_color", "#2f81f7", 16) or "#2f81f7")[:16],
                "description": _clean_str("description", ""),
                "identity_prompt": _clean_str("identity_prompt", ""),
                "investigation_rules": _clean_str("investigation_rules", ""),
                "allowed_tools_json": json.dumps(tools_list, separators=(",", ":")),
                "preferred_provider": _clean_str("preferred_provider", "", 64),
                "preferred_model": _clean_str("preferred_model", "", 160),
                "temperature": eff_temp,
                "reasoning_effort": _clean_str("reasoning_effort", "", 32),
                "max_tool_steps": eff_steps,
                "untrusted_strict_mode": bool(payload.get("untrusted_strict_mode", False)),
                "is_builtin": bool(payload.get("is_builtin", existing.get("is_builtin", False) if existing else False)),
                "is_default": is_def,
                "enabled": bool(payload.get("enabled", True)),
                "created_by": _clean_str("created_by", str(self._config.analyst_id or ""), 128),
                "updated_at": now,
            }
            if existing is None:
                sess.execute(
                    insert(soc_personas_table).values(
                        id=clean_id,
                        profile_name=prof,
                        created_at=float(payload.get("created_at") or now),
                        **values,
                    )
                )
            else:
                sess.execute(
                    update(soc_personas_table)
                    .where(
                        soc_personas_table.c.id == clean_id,
                        soc_personas_table.c.profile_name == prof,
                    )
                    .values(**values)
                )
            emit_postgres_sync_notify(
                sess,
                self._dialect,
                "personas_updated",
                profile_name=prof,
                extra={"persona_id": clean_id},
            )
            saved = (
                sess.execute(
                    select(soc_personas_table).where(
                        soc_personas_table.c.id == clean_id,
                        soc_personas_table.c.profile_name == prof,
                    )
                )
                .mappings()
                .one()
            )
            return self._row_to_persona_dict(saved)

        return self._run_write_tx(_tx)

    def delete_persona(
        self,
        persona_id: str,
        *,
        profile_name: str | None = None,
    ) -> bool:
        """Delete a non-builtin persona by ``id``."""
        clean_id = str(persona_id or "").strip()[:128]
        if not clean_id:
            return False
        self._ensure_ready()
        prof = self._effective_profile(profile_name)

        def _tx(sess: Session) -> bool:
            res = sess.execute(
                delete(soc_personas_table).where(
                    soc_personas_table.c.id == clean_id,
                    soc_personas_table.c.profile_name == prof,
                )
            )
            deleted = int(getattr(res, "rowcount", 0) or 0) > 0
            if deleted:
                emit_postgres_sync_notify(
                    sess,
                    self._dialect,
                    "personas_updated",
                    profile_name=prof,
                    extra={"persona_id": clean_id, "deleted": True},
                )
            return deleted

        return self._run_write_tx(_tx)
