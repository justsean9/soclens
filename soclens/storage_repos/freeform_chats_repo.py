"""StorageManager domain repository mixin: FreeformChatsRepoMixin."""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Mapping, Sequence
from typing import Any, TypeVar, cast

from sqlalchemy import (
    delete,
    func,
    insert,
    or_,
    select,
    update,
)
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session

from soclens.agent.audit import redact_sensitive_data
from soclens.platform.identity import analyst_ids_match, normalize_analyst_id
from soclens.storage_repos.engine_base import (
    _json_dumps_safe,
    _now_iso,
    _parse_json_list_safe,
)
from soclens.storage_repos.knowledge_maintenance import KnowledgeMaintenanceMixin
from soclens.storage_repos.tables import (
    freeform_messages_table,
    freeform_threads_table,
)

_PyList = list
_T = TypeVar("_T")
logger = logging.getLogger("soclens.storage_repos")


class FreeformChatsRepoMixin(KnowledgeMaintenanceMixin):
    @staticmethod
    def _parse_shared_with(raw: Any) -> _PyList[str]:
        if raw is None:
            return []
        items: Any = raw
        if isinstance(raw, str):
            txt = raw.strip()
            if not txt:
                return []
            try:
                items = json.loads(txt)
            except ValueError:
                items = [p.strip() for p in txt.split(",") if p.strip()]
        if not isinstance(items, (list, tuple, set)):
            return []
        seen: set[str] = set()
        out: _PyList[str] = []
        for entry in items:
            norm = normalize_analyst_id(str(entry or "").strip())
            if norm and norm not in seen:
                seen.add(norm)
                out.append(norm)
        return out

    @classmethod
    def _thread_visible_to(cls, row: Mapping[Any, Any], viewer_id: str | None) -> bool:
        owner_id = str(row.get("owner_id") or "")
        if viewer_id and analyst_ids_match(owner_id, viewer_id):
            return True
        if not bool(row.get("is_shared", False)):
            return False
        shared_with = cls._parse_shared_with(row.get("shared_with_json"))
        if not shared_with:
            return True
        norm_viewer = normalize_analyst_id(viewer_id)
        return bool(norm_viewer and norm_viewer in shared_with)

    @staticmethod
    def _row_to_freeform_thread(
        row: Mapping[Any, Any],
        *,
        message_count: int = 0,
        viewer_id: str | None = None,
    ) -> dict[str, Any]:
        owner_id = str(row.get("owner_id") or "")
        is_shared = bool(row.get("is_shared", False))
        shared_with = FreeformChatsRepoMixin._parse_shared_with(row.get("shared_with_json"))
        has_viewer = viewer_id is not None and bool(str(viewer_id).strip())
        is_owner = analyst_ids_match(owner_id, viewer_id) if has_viewer else True
        return {
            "id": str(row["id"]),
            "profile_name": str(row["profile_name"]),
            "owner_id": owner_id,
            "owner_workstation": str(row.get("owner_workstation") or ""),
            "is_shared": is_shared,
            "shared_at": str(row.get("shared_at") or ""),
            "shared_with": shared_with,
            "is_owner": is_owner,
            "can_unshare": is_owner,
            "can_delete": is_owner,
            "title": str(row["title"]),
            "pinned": bool(row["pinned"]),
            "provider": str(row["provider"]),
            "model": str(row["model"]),
            "persona_id": str(row.get("persona_id") or ""),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "message_count": int(message_count),
        }

    @staticmethod
    def _row_to_freeform_message(row: Mapping[Any, Any]) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "thread_id": str(row["thread_id"]),
            "seq": int(row["seq"]),
            "role": str(row["role"]),
            "author_id": str(row.get("author_id") or ""),
            "content": str(row["content"]),
            "thinking_steps": _parse_json_list_safe(row["thinking_json"]),
            "tool_calls": _parse_json_list_safe(row["tool_calls_json"]),
            "matched_findings": _parse_json_list_safe(row["matched_findings_json"]),
            "short_note": str(row["short_note"]),
            "created_at": str(row["created_at"]),
        }

    def list_freeform_threads(
        self,
        *,
        profile_name: str | None = None,
        limit: int = 200,
        viewer_id: str | None = None,
        scope: str = "all",
    ) -> _PyList[dict[str, Any]]:
        """List free-form threads visible to ``viewer_id`` (owned + shared)."""
        self._ensure_ready()
        eff_limit = max(1, min(int(limit), 1000))
        clean_profile = (
            ""
            if profile_name == "*"
            else self._effective_profile(profile_name)
        )
        eff_viewer = (
            str(viewer_id).strip()[:128]
            if viewer_id is not None and str(viewer_id).strip()
            else str(self._config.analyst_id or "").strip()[:128]
        )
        norm_viewer = normalize_analyst_id(eff_viewer)
        clean_scope = str(scope or "all").strip().lower()

        with self.session() as sess:
            stmt = select(freeform_threads_table)
            if clean_profile:
                stmt = stmt.where(freeform_threads_table.c.profile_name == clean_profile)
            if clean_scope == "mine":
                if norm_viewer:
                    stmt = stmt.where(func.lower(freeform_threads_table.c.owner_id) == norm_viewer)
                else:
                    stmt = stmt.where(freeform_threads_table.c.owner_id == "")
            elif clean_scope == "shared":
                stmt = stmt.where(freeform_threads_table.c.is_shared.is_(True))
            else:
                if norm_viewer:
                    stmt = stmt.where(
                        or_(
                            func.lower(freeform_threads_table.c.owner_id) == norm_viewer,
                            freeform_threads_table.c.is_shared.is_(True),
                        )
                    )
                else:
                    stmt = stmt.where(freeform_threads_table.c.is_shared.is_(True))
            stmt = stmt.order_by(
                freeform_threads_table.c.pinned.desc(),
                freeform_threads_table.c.updated_at.desc(),
                freeform_threads_table.c.id.desc(),
            ).limit(eff_limit)
            rows = list(sess.execute(stmt).mappings().all())
            if clean_scope != "mine":
                rows = [r for r in rows if self._thread_visible_to(r, eff_viewer)]

            counts_by_id: dict[str, int] = {}
            thread_ids = [str(r["id"]) for r in rows]
            if thread_ids:
                count_rows = sess.execute(
                    select(
                        freeform_messages_table.c.thread_id,
                        func.count(freeform_messages_table.c.id),
                    )
                    .where(freeform_messages_table.c.thread_id.in_(thread_ids))
                    .group_by(freeform_messages_table.c.thread_id)
                ).all()
                counts_by_id = {str(tid): int(cnt) for tid, cnt in count_rows}

        return [
            self._row_to_freeform_thread(
                r,
                message_count=counts_by_id.get(str(r["id"]), 0),
                viewer_id=eff_viewer,
            )
            for r in rows
        ]

    def create_freeform_thread(
        self,
        *,
        thread_id: str | None = None,
        title: str = "New Hunt",
        profile_name: str | None = None,
        pinned: bool = False,
        provider: str = "",
        model: str = "",
        persona_id: str = "",
        owner_id: str | None = None,
        owner_workstation: str | None = None,
        is_shared: bool = False,
        shared_with: _PyList[str] | None = None,
    ) -> dict[str, Any]:
        """Create and persist a new free-form hunt chat thread owned by ``owner_id``."""
        self._ensure_ready()
        clean_id = (
            str(thread_id).strip()[:128]
            if thread_id is not None and str(thread_id).strip()
            else f"ff-{uuid.uuid4().hex[:16]}"
        )
        eff_profile = (
            str(profile_name).strip()[:128]
            if profile_name is not None and str(profile_name).strip()
            else (self._config.profile_name or "default")[:128]
        )
        eff_owner = (
            str(owner_id).strip()[:128]
            if owner_id is not None and str(owner_id).strip()
            else str(self._config.analyst_id or "").strip()[:128]
        )
        eff_ws = (
            str(owner_workstation).strip()[:128]
            if owner_workstation is not None and str(owner_workstation).strip()
            else str(self._config.workstation_id or "").strip()[:128]
        )
        safe_owner = str(redact_sensitive_data(eff_owner))[:128]
        safe_ws = str(redact_sensitive_data(eff_ws))[:128]
        safe_title = str(
            redact_sensitive_data(str(title or "New Hunt").strip() or "New Hunt", preserve_env_var_refs=True)
        )
        safe_provider = str(redact_sensitive_data(str(provider or "").strip()))[:64]
        safe_model = str(redact_sensitive_data(str(model or "").strip()))[:128]
        now_iso = _now_iso()
        shared_with_list = self._parse_shared_with(shared_with)
        shared_flag = bool(is_shared) or bool(shared_with_list)

        row_values = {
            "id": clean_id,
            "profile_name": eff_profile,
            "owner_id": safe_owner,
            "owner_workstation": safe_ws,
            "is_shared": shared_flag,
            "shared_at": now_iso if shared_flag else "",
            "shared_with_json": json.dumps(shared_with_list if shared_flag else [], separators=(",", ":")),
            "title": safe_title,
            "pinned": bool(pinned),
            "provider": safe_provider,
            "model": safe_model,
            "persona_id": str(persona_id or "").strip()[:128],
            "created_at": now_iso,
            "updated_at": now_iso,
        }

        def _tx(sess: Session) -> None:
            sess.execute(insert(freeform_threads_table).values(**row_values))

        self._run_write_tx(_tx)
        out = {
            **row_values,
            "shared_with": shared_with_list if shared_flag else [],
            "is_owner": True,
            "can_unshare": True,
            "can_delete": True,
            "message_count": 0,
            "messages": [],
        }
        out.pop("shared_with_json", None)
        return out

    def get_freeform_thread(
        self,
        thread_id: str,
        *,
        viewer_id: str | None = None,
        enforce_access: bool = False,
        include_messages: bool = True,
        profile_name: str | None = None,
    ) -> dict[str, Any] | None:
        """Fetch a free-form thread with ordered messages, enforcing privacy when requested."""
        clean_id = str(thread_id or "").strip()
        if not clean_id:
            return None
        self._ensure_ready()
        eff_viewer = (
            str(viewer_id).strip()[:128]
            if viewer_id is not None and str(viewer_id).strip()
            else str(self._config.analyst_id or "").strip()[:128]
        )
        msg_rows: list[Any] = []
        with self.session() as sess:
            t_stmt = select(freeform_threads_table).where(
                freeform_threads_table.c.id == clean_id
            )
            if profile_name != "*":
                t_stmt = t_stmt.where(
                    freeform_threads_table.c.profile_name
                    == self._effective_profile(profile_name)
                )
            t_row = sess.execute(t_stmt).mappings().first()
            if t_row is None:
                return None
            row_owner = str(t_row.get("owner_id") or "")
            if enforce_access and not self._thread_visible_to(t_row, eff_viewer):
                raise PermissionError(
                    f"Thread {clean_id} is private to owner {row_owner or 'another analyst'}."
                )
            if include_messages:
                msg_rows = list(
                    sess.execute(
                        select(freeform_messages_table)
                        .where(freeform_messages_table.c.thread_id == clean_id)
                        .order_by(
                            freeform_messages_table.c.seq.asc(),
                            freeform_messages_table.c.created_at.asc(),
                            freeform_messages_table.c.id.asc(),
                        )
                    )
                    .mappings()
                    .all()
                )
        messages = [self._row_to_freeform_message(m) for m in msg_rows] if include_messages else []
        out = self._row_to_freeform_thread(t_row, message_count=len(messages), viewer_id=eff_viewer)
        out["messages"] = messages
        return out

    def update_freeform_thread(
        self,
        thread_id: str,
        *,
        title: str | None = None,
        pinned: bool | None = None,
        provider: str | None = None,
        model: str | None = None,
        persona_id: str | None = None,
        is_shared: bool | None = None,
        shared_with: _PyList[str] | None = None,
        actor_id: str | None = None,
        enforce_ownership: bool = False,
        profile_name: str | None = None,
    ) -> dict[str, Any] | None:
        """Update mutable metadata or sharing state on a free-form thread."""
        clean_id = str(thread_id or "").strip()
        if not clean_id:
            return None
        self._ensure_ready()
        eff_prof = "" if profile_name == "*" else self._effective_profile(profile_name)
        eff_actor = (
            str(actor_id).strip()[:128]
            if actor_id is not None and str(actor_id).strip()
            else str(self._config.analyst_id or "").strip()[:128]
        )

        now_iso = _now_iso()
        updates: dict[str, Any] = {"updated_at": now_iso}
        if title is not None:
            cleaned_title = str(title).strip() or "New Hunt"
            updates["title"] = str(
                redact_sensitive_data(cleaned_title, preserve_env_var_refs=True)
            )
        if pinned is not None:
            updates["pinned"] = bool(pinned)
        if provider is not None:
            updates["provider"] = str(redact_sensitive_data(str(provider).strip()))[:64]
        if model is not None:
            updates["model"] = str(redact_sensitive_data(str(model).strip()))[:128]
        if persona_id is not None:
            updates["persona_id"] = str(persona_id).strip()[:128]
        if shared_with is not None:
            sw_list = self._parse_shared_with(shared_with)
            updates["shared_with_json"] = json.dumps(sw_list, separators=(",", ":"))
            if sw_list and is_shared is None:
                is_shared = True
        if is_shared is not None:
            updates["is_shared"] = bool(is_shared)
            updates["shared_at"] = now_iso if is_shared else ""
            if not is_shared:
                updates["shared_with_json"] = "[]"

        def _tx(sess: Session) -> dict[str, Any] | None:
            ex_stmt = select(freeform_threads_table).where(
                freeform_threads_table.c.id == clean_id
            )
            if eff_prof:
                ex_stmt = ex_stmt.where(freeform_threads_table.c.profile_name == eff_prof)
            existing = sess.execute(ex_stmt).mappings().first()
            if existing is None:
                return None
            row_owner = str(existing.get("owner_id") or "")
            is_owner = analyst_ids_match(row_owner, eff_actor)
            if enforce_ownership and not is_owner:
                if is_shared is False:
                    raise PermissionError(
                        f"Only the original thread owner ({row_owner or 'creator'}) can unshare this chat."
                    )
                raise PermissionError(
                    f"Only the original thread owner ({row_owner or 'creator'}) can modify thread settings."
                )
            upd_stmt = (
                update(freeform_threads_table)
                .where(freeform_threads_table.c.id == clean_id)
                .values(**updates)
            )
            if eff_prof:
                upd_stmt = upd_stmt.where(freeform_threads_table.c.profile_name == eff_prof)
            sess.execute(upd_stmt)
            updated_row = (
                sess.execute(
                    select(freeform_threads_table).where(freeform_threads_table.c.id == clean_id)
                )
                .mappings()
                .first()
            )
            msg_count_row = sess.execute(
                select(func.count(freeform_messages_table.c.id)).where(
                    freeform_messages_table.c.thread_id == clean_id
                )
            ).scalar()
            if updated_row is None:
                return None
            return self._row_to_freeform_thread(
                updated_row,
                message_count=int(msg_count_row or 0),
                viewer_id=eff_actor,
            )

        return self._run_write_tx(_tx)

    def delete_freeform_thread(
        self,
        thread_id: str,
        *,
        actor_id: str | None = None,
        enforce_ownership: bool = False,
        profile_name: str | None = None,
    ) -> bool:
        """Delete a free-form thread and explicitly remove all child messages."""
        clean_id = str(thread_id or "").strip()
        if not clean_id:
            return False
        self._ensure_ready()
        eff_prof = "" if profile_name == "*" else self._effective_profile(profile_name)
        eff_actor = (
            str(actor_id).strip()[:128]
            if actor_id is not None and str(actor_id).strip()
            else str(self._config.analyst_id or "").strip()[:128]
        )

        def _tx(sess: Session) -> bool:
            ex_stmt = select(freeform_threads_table.c.owner_id).where(
                freeform_threads_table.c.id == clean_id
            )
            if eff_prof:
                ex_stmt = ex_stmt.where(freeform_threads_table.c.profile_name == eff_prof)
            existing = sess.execute(ex_stmt).mappings().first()
            if existing is None:
                return False
            row_owner = str(existing.get("owner_id") or "")
            if enforce_ownership and row_owner and not analyst_ids_match(row_owner, eff_actor):
                raise PermissionError(
                    f"Only the original thread owner ({row_owner}) can delete this chat."
                )
            sess.execute(
                delete(freeform_messages_table).where(
                    freeform_messages_table.c.thread_id == clean_id
                )
            )
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(freeform_threads_table).where(freeform_threads_table.c.id == clean_id)
                ),
            )
            return bool(res.rowcount and res.rowcount > 0)

        return self._run_write_tx(_tx)

    def append_freeform_message(
        self,
        thread_id: str,
        *,
        message_id: str | None = None,
        role: str = "user",
        author_id: str | None = None,
        content: str = "",
        thinking_steps: Sequence[Any] | None = None,
        tool_calls: Sequence[Any] | None = None,
        matched_findings: Sequence[Any] | None = None,
        short_note: str = "",
        created_at: str | None = None,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Append a redacted message with deterministic ``seq`` to an existing thread."""
        clean_thread_id = str(thread_id or "").strip()
        if not clean_thread_id:
            raise ValueError("thread_id cannot be empty.")
        clean_role = str(role or "").strip().lower()
        if clean_role not in ("user", "assistant", "system"):
            raise ValueError(f"Unsupported freeform message role: {role!r}")

        self._ensure_ready()
        clean_msg_id = (
            str(message_id).strip()[:128]
            if message_id is not None and str(message_id).strip()
            else f"ffm-{uuid.uuid4().hex[:16]}"
        )
        now_iso = _now_iso()
        msg_created_at = (
            str(created_at).strip()[:64]
            if created_at is not None and str(created_at).strip()
            else now_iso
        )
        eff_author = str(
            redact_sensitive_data(
                str(author_id or self._config.analyst_id or "").strip()
            )
        )[:128]

        safe_content = str(
            redact_sensitive_data(str(content or ""), preserve_env_var_refs=True)
        )
        safe_short_note = str(
            redact_sensitive_data(str(short_note or ""), preserve_env_var_refs=True)
        )
        safe_thinking = redact_sensitive_data(
            list(thinking_steps) if thinking_steps is not None else [],
            preserve_env_var_refs=True,
        )
        safe_tool_calls = redact_sensitive_data(
            list(tool_calls) if tool_calls is not None else [],
            preserve_env_var_refs=True,
        )
        safe_matched = redact_sensitive_data(
            list(matched_findings) if matched_findings is not None else [],
            preserve_env_var_refs=True,
        )
        if not isinstance(safe_thinking, list):
            safe_thinking = []
        if not isinstance(safe_tool_calls, list):
            safe_tool_calls = []
        if not isinstance(safe_matched, list):
            safe_matched = []

        thinking_json = _json_dumps_safe(safe_thinking)
        tool_calls_json = _json_dumps_safe(safe_tool_calls)
        matched_json = _json_dumps_safe(safe_matched)

        eff_prof = "" if profile_name == "*" else self._effective_profile(profile_name)

        def _tx(sess: Session) -> int:
            p_stmt = select(freeform_threads_table.c.id).where(
                freeform_threads_table.c.id == clean_thread_id
            )
            if eff_prof:
                p_stmt = p_stmt.where(freeform_threads_table.c.profile_name == eff_prof)
            parent = sess.execute(p_stmt).first()
            if parent is None:
                raise KeyError(f"Free-form thread not found: {clean_thread_id}")

            max_seq = sess.execute(
                select(func.max(freeform_messages_table.c.seq)).where(
                    freeform_messages_table.c.thread_id == clean_thread_id
                )
            ).scalar()
            next_seq = (int(max_seq) + 1) if max_seq is not None else 1

            sess.execute(
                insert(freeform_messages_table).values(
                    id=clean_msg_id,
                    thread_id=clean_thread_id,
                    seq=next_seq,
                    role=clean_role,
                    author_id=eff_author,
                    content=safe_content,
                    thinking_json=thinking_json,
                    tool_calls_json=tool_calls_json,
                    matched_findings_json=matched_json,
                    short_note=safe_short_note,
                    created_at=msg_created_at,
                )
            )
            sess.execute(
                update(freeform_threads_table)
                .where(freeform_threads_table.c.id == clean_thread_id)
                .values(updated_at=now_iso)
            )
            return next_seq

        assigned_seq = self._run_write_tx(_tx)
        return {
            "id": clean_msg_id,
            "thread_id": clean_thread_id,
            "seq": assigned_seq,
            "role": clean_role,
            "author_id": eff_author,
            "content": safe_content,
            "thinking_steps": safe_thinking,
            "tool_calls": safe_tool_calls,
            "matched_findings": safe_matched,
            "short_note": safe_short_note,
            "created_at": msg_created_at,
        }
