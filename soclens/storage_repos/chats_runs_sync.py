"""StorageManager domain repository mixin: ChatsRunsSyncMixin."""

from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from collections.abc import Mapping, Sequence
from typing import Any, TypeVar, cast

from sqlalchemy import (
    and_,
    delete,
    func,
    insert,
    or_,
    select,
    update,
)
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from soclens.agent_audit import redact_sensitive_data
from soclens.identity import analyst_ids_match, normalize_analyst_id
from soclens.storage_repos.engine_base import (
    _dialect_insert,
    _json_dumps_safe,
    _now_iso,
    _parse_json_list_safe,
)
from soclens.storage_repos.knowledge_maintenance import KnowledgeMaintenanceMixin
from soclens.storage_repos.tables import (
    ai_runs_table,
    alert_snapshots_table,
    chat_live_states_table,
    discovered_tenants_table,
    event_ai_panels_table,
    freeform_messages_table,
    freeform_threads_table,
    queue_item_chats_table,
    rf_user_mappings_table,
    sync_leases_table,
    ui_branding_table,
    user_credentials_table,
    user_profiles_table,
)

_PyList = list
_T = TypeVar("_T")
logger = logging.getLogger("soclens.storage")

class ChatsRunsSyncMixin(KnowledgeMaintenanceMixin):
    # Free-Form Hunt & Research Chat Threads Persistence
    # ------------------------------------------------------------------

    @staticmethod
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
        shared_with = ChatsRunsSyncMixin._parse_shared_with(row.get("shared_with_json"))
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

    # ------------------------------------------------------------------
    # Live Collaborative Typing / Streaming Presence & Multi-Instance Sync
    # ------------------------------------------------------------------

    @staticmethod
    def _live_state_key(
        scope_type: str,
        scope_id: str,
        sub_id: str,
        actor_id: str,
        client_id: str,
        kind: str,
        *,
        profile_name: str = "default",
    ) -> str:
        clean_prof = (str(profile_name or "default").strip()[:128] or "default")
        clean_type = (str(scope_type or "freeform").strip().lower() or "freeform")[:16]
        clean_kind = (str(kind or "typing").strip().lower() or "typing")[:16]
        raw = "|".join(
            [
                clean_prof,
                clean_type,
                str(scope_id or "").strip(),
                str(sub_id or "").strip(),
                str(actor_id or "").strip().lower(),
                str(client_id or "").strip(),
                clean_kind,
            ]
        )
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:48]
        return f"{clean_type}:{digest}:{clean_kind}"

    @staticmethod
    def _row_to_live_state(row: Mapping[Any, Any]) -> dict[str, Any]:
        try:
            payload = json.loads(str(row.get("payload_json") or "{}"))
            if not isinstance(payload, dict):
                payload = {}
        except ValueError:
            payload = {}
        return {
            "live_key": str(row.get("live_key") or ""),
            "profile_name": str(row.get("profile_name") or "default"),
            "scope_type": str(row.get("scope_type") or ""),
            "scope_id": str(row.get("scope_id") or ""),
            "sub_id": str(row.get("sub_id") or ""),
            "actor_id": str(row.get("actor_id") or ""),
            "client_id": str(row.get("client_id") or ""),
            "kind": str(row.get("kind") or "typing"),
            "payload": payload,
            "updated_at": float(row.get("updated_at") or 0.0),
            "expires_at": float(row.get("expires_at") or 0.0),
        }

    def upsert_live_chat_state(
        self,
        *,
        scope_type: str,
        scope_id: str,
        sub_id: str = "",
        actor_id: str = "",
        client_id: str = "",
        kind: str = "typing",
        payload: Mapping[str, Any] | None = None,
        ttl_seconds: float = 14.0,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Upsert an ephemeral collaborative typing or AI-streaming state row."""
        clean_prof = self._effective_profile(profile_name)
        clean_type = str(scope_type or "freeform").strip().lower()[:24] or "freeform"
        clean_scope = str(scope_id or "").strip()[:255]
        clean_sub = str(sub_id or "").strip()[:128]
        clean_actor = str(actor_id or self._config.analyst_id or "").strip()[:128]
        clean_client = str(client_id or "").strip()[:64]
        clean_kind = str(kind or "typing").strip().lower()[:24] or "typing"
        if not clean_scope:
            return {}

        now = time.time()
        expires = now + max(3.0, min(float(ttl_seconds), 300.0))
        safe_payload = redact_sensitive_data(dict(payload or {}))
        if not isinstance(safe_payload, dict):
            safe_payload = {}
        # Cap large streaming content smoothly before JSON serialization
        if isinstance(safe_payload.get("content"), str) and len(safe_payload["content"]) > 32000:
            safe_payload["content"] = safe_payload["content"][-32000:]
        payload_str = json.dumps(safe_payload, ensure_ascii=False, default=str)[:48000]
        live_key = self._live_state_key(
            clean_type,
            clean_scope,
            clean_sub,
            clean_actor,
            clean_client,
            clean_kind,
            profile_name=clean_prof,
        )
        row_values = {
            "profile_name": clean_prof,
            "scope_type": clean_type,
            "scope_id": clean_scope,
            "sub_id": clean_sub,
            "actor_id": clean_actor,
            "client_id": clean_client,
            "kind": clean_kind,
            "payload_json": payload_str,
            "updated_at": now,
            "expires_at": expires,
        }
        self._ensure_ready()

        should_purge = (now - float(getattr(self, "_last_live_state_purge_at", 0.0))) >= 15.0

        def _tx(sess: Session) -> None:
            if should_purge:
                sess.execute(
                    delete(chat_live_states_table).where(
                        chat_live_states_table.c.expires_at < (now - 30.0)
                    )
                )
                self._last_live_state_purge_at = now
            ins_factory = _dialect_insert(self._dialect, chat_live_states_table)
            if ins_factory is not None:
                stmt = ins_factory.values(live_key=live_key, **row_values)
                sess.execute(
                    stmt.on_conflict_do_update(
                        index_elements=["live_key"],
                        set_={k: getattr(stmt.excluded, k) for k in row_values},
                    )
                )
                return

            exists = (
                sess.execute(
                    select(chat_live_states_table.c.live_key).where(
                        chat_live_states_table.c.live_key == live_key
                    )
                ).first()
                is not None
            )
            if exists:
                sess.execute(
                    update(chat_live_states_table)
                    .where(chat_live_states_table.c.live_key == live_key)
                    .values(**row_values)
                )
            else:
                sess.execute(
                    insert(chat_live_states_table).values(live_key=live_key, **row_values)
                )

        self._run_write_tx(_tx)
        return {
            "live_key": live_key,
            **row_values,
            "payload": safe_payload,
        }

    def clear_live_chat_state(
        self,
        *,
        scope_type: str,
        scope_id: str,
        sub_id: str = "",
        actor_id: str = "",
        client_id: str = "",
        kind: str | None = None,
        all_actors: bool = False,
        profile_name: str | None = None,
    ) -> int:
        """Delete matching ephemeral typing/streaming live state row(s)."""
        clean_prof = self._effective_profile(profile_name)
        clean_type = str(scope_type or "freeform").strip().lower()[:24]
        clean_scope = str(scope_id or "").strip()[:255]
        clean_sub = str(sub_id or "").strip()[:128]
        clean_actor = (
            ""
            if all_actors
            else str(actor_id or self._config.analyst_id or "").strip()[:128]
        )
        clean_client = str(client_id or "").strip()[:64]
        if not clean_scope:
            return 0
        self._ensure_ready()

        def _tx(sess: Session) -> int:
            stmt = delete(chat_live_states_table).where(
                and_(
                    chat_live_states_table.c.profile_name == clean_prof,
                    chat_live_states_table.c.scope_type == clean_type,
                    chat_live_states_table.c.scope_id == clean_scope,
                    chat_live_states_table.c.sub_id == clean_sub,
                )
            )
            if clean_actor:
                stmt = stmt.where(
                    func.lower(chat_live_states_table.c.actor_id) == clean_actor.lower()
                )
            if clean_client:
                stmt = stmt.where(chat_live_states_table.c.client_id == clean_client)
            if kind is not None:
                stmt = stmt.where(chat_live_states_table.c.kind == str(kind).strip().lower())
            res = cast(CursorResult[Any], sess.execute(stmt))
            return int(res.rowcount or 0)

        return self._run_write_tx(_tx)

    def list_live_chat_states(
        self,
        *,
        scope_type: str | None = None,
        scope_id: str | None = None,
        sub_id: str | None = None,
        profile_name: str | None = None,
    ) -> _PyList[dict[str, Any]]:
        """List active non-expired typing/streaming states across instances."""
        now = time.time()
        self._ensure_ready()
        stmt = select(chat_live_states_table).where(
            chat_live_states_table.c.expires_at > now
        )
        if profile_name != "*":
            stmt = stmt.where(
                chat_live_states_table.c.profile_name
                == self._effective_profile(profile_name)
            )
        if scope_type is not None:
            stmt = stmt.where(
                chat_live_states_table.c.scope_type == str(scope_type).strip().lower()
            )
        if scope_id is not None:
            stmt = stmt.where(chat_live_states_table.c.scope_id == str(scope_id).strip())
        if sub_id is not None:
            stmt = stmt.where(chat_live_states_table.c.sub_id == str(sub_id).strip())
        stmt = stmt.order_by(chat_live_states_table.c.updated_at.asc())
        rows = self._run_read_op(lambda sess: list(sess.execute(stmt).mappings().all()))
        return [self._row_to_live_state(r) for r in rows]

    @staticmethod
    def _row_to_ai_run(
        row: Mapping[Any, Any],
        *,
        include_details: bool = True,
        preview_chars: int = 1200,
    ) -> dict[str, Any]:
        try:
            thinking = json.loads(str(row.get("thinking_json") or "[]"))
            if not isinstance(thinking, list):
                thinking = []
        except ValueError:
            thinking = []
        try:
            tool_calls = json.loads(str(row.get("tool_calls_json") or "[]"))
            if not isinstance(tool_calls, list):
                tool_calls = []
        except ValueError:
            tool_calls = []
        status = str(row.get("status") or "running")
        is_active = status in ("queued", "running", "cancelling")
        started_at = float(row.get("started_at") or 0.0)
        completed_at = float(row.get("completed_at") or 0.0)
        now = time.time()
        elapsed = (
            max(0.0, completed_at - started_at)
            if completed_at > 0 and started_at > 0
            else (max(0.0, now - started_at) if started_at > 0 else 0.0)
        )
        step_count = len(thinking) + len(tool_calls)
        partial_raw = str(row.get("partial_content") or "")
        if include_details:
            thinking_out = thinking
            tools_out = tool_calls
            partial_out = partial_raw
        else:
            thinking_out = []
            tools_out = []
            if is_active:
                partial_out = (
                    partial_raw[-preview_chars:]
                    if preview_chars > 0 and len(partial_raw) > preview_chars
                    else partial_raw
                )
            else:
                partial_out = ""
        return {
            "run_id": str(row.get("run_id") or ""),
            "profile_name": str(row.get("profile_name") or "default"),
            "scope_type": str(row.get("scope_type") or "freeform"),
            "scope_id": str(row.get("scope_id") or ""),
            "sub_id": str(row.get("sub_id") or "default"),
            "actor_id": str(row.get("actor_id") or ""),
            "client_id": str(row.get("client_id") or ""),
            "provider": str(row.get("provider") or ""),
            "model": str(row.get("model") or ""),
            "mode": str(row.get("mode") or "ask_only"),
            "question": str(row.get("question") or ""),
            "status": status,
            "is_active": is_active,
            "phase": str(row.get("phase") or ""),
            "active_tool": str(row.get("active_tool") or ""),
            "thinking_steps": thinking_out,
            "tool_calls": tools_out,
            "step_count": step_count,
            "partial_content": partial_out,
            "error": str(row.get("error") or ""),
            "started_at": started_at,
            "updated_at": float(row.get("updated_at") or 0.0),
            "completed_at": completed_at,
            "elapsed_seconds": round(elapsed, 1),
        }

    def upsert_ai_run(
        self,
        *,
        run_id: str,
        scope_type: str = "freeform",
        scope_id: str = "",
        sub_id: str = "default",
        actor_id: str = "",
        client_id: str = "",
        profile_name: str | None = None,
        provider: str | None = None,
        model: str | None = None,
        mode: str | None = None,
        question: str | None = None,
        status: str = "running",
        phase: str | None = None,
        active_tool: str | None = None,
        thinking_steps: Sequence[str] | None = None,
        tool_calls: Sequence[Mapping[str, Any]] | None = None,
        partial_content: str | None = None,
        error: str | None = None,
        started_at: float | None = None,
        completed_at: float | None = None,
    ) -> dict[str, Any]:
        """Persist or update a tracked AI run across Free-Form Chat and Queue Triage."""
        clean_run = str(run_id or "").strip()[:128]
        if not clean_run:
            raise ValueError("run_id is required")
        clean_type = (str(scope_type or "freeform").strip().lower() or "freeform")[:24]
        clean_scope = str(scope_id or "").strip()[:255]
        clean_sub = (str(sub_id or "default").strip() or "default")[:128]
        clean_actor = str(actor_id or self._config.analyst_id or "").strip()[:128]
        clean_client = str(client_id or "").strip()[:64]
        clean_prof = self._effective_profile(profile_name)
        clean_status = (str(status or "running").strip().lower() or "running")[:32]
        now = time.time()
        self._ensure_ready()

        safe_question = (
            str(redact_sensitive_data(str(question or ""))).strip()[:4000]
            if question is not None
            else None
        )
        safe_partial = (
            str(redact_sensitive_data(str(partial_content or "")))[-64000:]
            if partial_content is not None
            else None
        )
        safe_error = (
            str(redact_sensitive_data(str(error or ""))).strip()[:4000]
            if error is not None
            else None
        )
        safe_phase = (
            str(redact_sensitive_data(str(phase or ""))).strip()[:256]
            if phase is not None
            else None
        )
        safe_tool = (
            str(redact_sensitive_data(str(active_tool or ""))).strip()[:128]
            if active_tool is not None
            else None
        )
        thinking_json: str | None = None
        if thinking_steps is not None:
            safe_th = redact_sensitive_data([str(s) for s in thinking_steps if str(s or "").strip()])
            thinking_json = json.dumps(safe_th if isinstance(safe_th, list) else [], ensure_ascii=False)[:48000]
        tool_calls_json: str | None = None
        if tool_calls is not None:
            safe_tc = redact_sensitive_data([dict(t) for t in tool_calls if isinstance(t, Mapping)])
            tool_calls_json = json.dumps(safe_tc if isinstance(safe_tc, list) else [], ensure_ascii=False, default=str)[:48000]

        def _tx(sess: Session) -> dict[str, Any]:
            existing = sess.execute(
                select(ai_runs_table).where(ai_runs_table.c.run_id == clean_run)
            ).mappings().first()
            eff_started = (
                float(started_at)
                if started_at is not None and started_at > 0
                else (float(existing["started_at"]) if existing and float(existing["started_at"] or 0.0) > 0 else now)
            )
            eff_completed = (
                float(completed_at)
                if completed_at is not None
                else (
                    now
                    if clean_status in ("completed", "cancelled", "error")
                    else float(existing["completed_at"]) if existing else 0.0
                )
            )
            vals: dict[str, Any] = {
                "profile_name": clean_prof,
                "scope_type": clean_type,
                "scope_id": clean_scope or (str(existing["scope_id"]) if existing else ""),
                "sub_id": clean_sub,
                "actor_id": clean_actor or (str(existing["actor_id"]) if existing else ""),
                "client_id": clean_client or (str(existing["client_id"]) if existing else ""),
                "provider": (
                    str(provider).strip()[:64]
                    if provider is not None
                    else (str(existing["provider"]) if existing else "")
                ),
                "model": (
                    str(model).strip()[:160]
                    if model is not None
                    else (str(existing["model"]) if existing else "")
                ),
                "mode": (
                    str(mode).strip()[:64]
                    if mode is not None
                    else (str(existing["mode"]) if existing else "ask_only")
                ),
                "question": (
                    safe_question
                    if safe_question is not None
                    else (str(existing["question"]) if existing else "")
                ),
                "status": clean_status,
                "phase": (
                    safe_phase
                    if safe_phase is not None
                    else (str(existing["phase"]) if existing else "")
                ),
                "active_tool": (
                    safe_tool
                    if safe_tool is not None
                    else (str(existing["active_tool"]) if existing else "")
                ),
                "thinking_json": (
                    thinking_json
                    if thinking_json is not None
                    else (str(existing["thinking_json"]) if existing else "[]")
                ),
                "tool_calls_json": (
                    tool_calls_json
                    if tool_calls_json is not None
                    else (str(existing["tool_calls_json"]) if existing else "[]")
                ),
                "partial_content": (
                    safe_partial
                    if safe_partial is not None
                    else (str(existing["partial_content"]) if existing else "")
                ),
                "error": (
                    safe_error
                    if safe_error is not None
                    else (str(existing["error"]) if existing else "")
                ),
                "started_at": eff_started,
                "updated_at": now,
                "completed_at": eff_completed,
            }
            if existing is not None:
                sess.execute(
                    update(ai_runs_table)
                    .where(ai_runs_table.c.run_id == clean_run)
                    .values(**vals)
                )
            else:
                sess.execute(insert(ai_runs_table).values(run_id=clean_run, **vals))
            return self._row_to_ai_run({"run_id": clean_run, **vals})

        return self._run_write_tx(_tx)

    def get_ai_run(
        self,
        run_id: str,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any] | None:
        clean_run = str(run_id or "").strip()
        if not clean_run:
            return None
        self._ensure_ready()
        stmt = select(ai_runs_table).where(ai_runs_table.c.run_id == clean_run)
        if profile_name != "*":
            stmt = stmt.where(
                ai_runs_table.c.profile_name == self._effective_profile(profile_name)
            )
        row = self._run_read_op(lambda sess: sess.execute(stmt).mappings().first())
        return self._row_to_ai_run(row) if row is not None else None

    def get_ai_run_status(
        self,
        run_id: str,
        *,
        profile_name: str | None = None,
    ) -> str:
        """Return only the status column for ``run_id`` (avoids parsing large JSON payloads)."""
        clean_run = str(run_id or "").strip()
        if not clean_run:
            return ""
        self._ensure_ready()
        stmt = select(ai_runs_table.c.status).where(ai_runs_table.c.run_id == clean_run)
        if profile_name != "*":
            stmt = stmt.where(
                ai_runs_table.c.profile_name == self._effective_profile(profile_name)
            )
        val = self._run_read_op(lambda sess: sess.execute(stmt).scalar_one_or_none())
        return str(val or "").strip().lower()

    def list_ai_runs(
        self,
        *,
        scope_type: str | None = None,
        scope_id: str | None = None,
        sub_id: str | None = None,
        status: str | None = None,
        active_only: bool = False,
        include_recent_seconds: float | None = 300.0,
        limit: int = 100,
        include_details: bool = True,
    ) -> _PyList[dict[str, Any]]:
        """List active and optionally recently finished AI runs."""
        self._ensure_ready()
        clean_prof = (self._config.profile_name or "").strip() or "default"
        now = time.time()
        if include_details:
            stmt = select(ai_runs_table)
        else:
            stmt = select(
                ai_runs_table.c.run_id,
                ai_runs_table.c.profile_name,
                ai_runs_table.c.scope_type,
                ai_runs_table.c.scope_id,
                ai_runs_table.c.sub_id,
                ai_runs_table.c.actor_id,
                ai_runs_table.c.client_id,
                ai_runs_table.c.provider,
                ai_runs_table.c.model,
                ai_runs_table.c.mode,
                ai_runs_table.c.question,
                ai_runs_table.c.status,
                ai_runs_table.c.phase,
                ai_runs_table.c.active_tool,
                ai_runs_table.c.error,
                ai_runs_table.c.started_at,
                ai_runs_table.c.updated_at,
                ai_runs_table.c.completed_at,
            )
        stmt = stmt.where(ai_runs_table.c.profile_name == clean_prof)
        if scope_type is not None:
            stmt = stmt.where(ai_runs_table.c.scope_type == str(scope_type).strip().lower())
        if scope_id is not None:
            stmt = stmt.where(ai_runs_table.c.scope_id == str(scope_id).strip())
        if sub_id is not None:
            stmt = stmt.where(ai_runs_table.c.sub_id == (str(sub_id).strip() or "default"))
        if status is not None:
            stmt = stmt.where(ai_runs_table.c.status == str(status).strip().lower())
        elif active_only:
            stmt = stmt.where(ai_runs_table.c.status.in_(("queued", "running", "cancelling")))
        elif include_recent_seconds is not None and include_recent_seconds > 0:
            cutoff = now - float(include_recent_seconds)
            stmt = stmt.where(
                or_(
                    ai_runs_table.c.status.in_(("queued", "running", "cancelling")),
                    ai_runs_table.c.updated_at >= cutoff,
                )
            )
        stmt = stmt.order_by(ai_runs_table.c.started_at.desc(), ai_runs_table.c.updated_at.desc()).limit(
            max(1, min(int(limit), 500))
        )

        def _read(sess: Session) -> _PyList[dict[str, Any]]:
            rows = [dict(r) for r in sess.execute(stmt).mappings().all()]
            if not include_details and rows:
                active_ids = [
                    str(r["run_id"])
                    for r in rows
                    if str(r.get("status") or "") in ("queued", "running", "cancelling")
                    and str(r.get("run_id") or "")
                ]
                if active_ids:
                    det_rows = (
                        sess.execute(
                            select(
                                ai_runs_table.c.run_id,
                                ai_runs_table.c.thinking_json,
                                ai_runs_table.c.tool_calls_json,
                                ai_runs_table.c.partial_content,
                            ).where(ai_runs_table.c.run_id.in_(active_ids))
                        )
                        .mappings()
                        .all()
                    )
                    by_id = {str(dr["run_id"]): dr for dr in det_rows}
                    for r in rows:
                        dr = by_id.get(str(r.get("run_id") or ""))
                        if dr is not None:
                            r["thinking_json"] = dr["thinking_json"]
                            r["tool_calls_json"] = dr["tool_calls_json"]
                            r["partial_content"] = dr["partial_content"]
            return [self._row_to_ai_run(r, include_details=include_details) for r in rows]

        return self._run_read_op(_read)

    def resolve_ai_run_scopes(
        self,
        runs: Sequence[Mapping[str, Any]],
        *,
        viewer_id: str | None = None,
        profile_name: str | None = None,
    ) -> _PyList[tuple[bool, str]]:
        """Batch-resolve ``(allowed, scope_title)`` for ``runs`` in a single read session."""
        if not runs:
            return []
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        eff_viewer = (
            str(viewer_id).strip()[:128]
            if viewer_id is not None and str(viewer_id).strip()
            else str(self._config.analyst_id or "").strip()[:128]
        )
        norm_viewer = eff_viewer.lower()
        freeform_ids = sorted(
            {
                str(r.get("scope_id") or "").strip()
                for r in runs
                if str(r.get("scope_type") or "freeform") == "freeform"
                and str(r.get("scope_id") or "").strip()
            }
        )
        queue_keys = sorted(
            {
                str(r.get("scope_id") or "").strip()
                for r in runs
                if str(r.get("scope_type") or "freeform") != "freeform"
                and str(r.get("scope_id") or "").strip()
            }
        )
        thread_rows_by_id: dict[str, Mapping[Any, Any]] = {}
        queue_titles: dict[tuple[str, str], str] = {}
        panel_titles: dict[tuple[str, str], str] = {}

        def _read(sess: Session) -> None:
            if freeform_ids:
                for row in (
                    sess.execute(
                        select(
                            freeform_threads_table.c.id,
                            freeform_threads_table.c.owner_id,
                            freeform_threads_table.c.is_shared,
                            freeform_threads_table.c.shared_with_json,
                            freeform_threads_table.c.title,
                        ).where(
                            and_(
                                freeform_threads_table.c.profile_name == clean_prof,
                                freeform_threads_table.c.id.in_(freeform_ids),
                            )
                        )
                    )
                    .mappings()
                    .all()
                ):
                    thread_rows_by_id[str(row["id"])] = row
            if queue_keys:
                for row in (
                    sess.execute(
                        select(
                            queue_item_chats_table.c.event_key,
                            queue_item_chats_table.c.chat_id,
                            queue_item_chats_table.c.title,
                        ).where(
                            and_(
                                queue_item_chats_table.c.profile_name == clean_prof,
                                queue_item_chats_table.c.event_key.in_(queue_keys),
                            )
                        )
                    )
                    .mappings()
                    .all()
                ):
                    ek = str(row["event_key"] or "")
                    cid = str(row["chat_id"] or "") or "default"
                    title = str(row.get("title") or "").strip()
                    if title:
                        queue_titles[(ek, cid)] = title
                missing_eks = sorted(
                    {
                        str(r.get("scope_id") or "").strip()
                        for r in runs
                        if str(r.get("scope_type") or "freeform") != "freeform"
                        and str(r.get("scope_id") or "").strip()
                        and (
                            str(r.get("scope_id") or "").strip(),
                            str(r.get("sub_id") or "default") or "default",
                        )
                        not in queue_titles
                    }
                )
                if missing_eks:
                    for row in (
                        sess.execute(
                            select(
                                event_ai_panels_table.c.event_key,
                                event_ai_panels_table.c.chat_id,
                                event_ai_panels_table.c.chat_title,
                            ).where(
                                and_(
                                    event_ai_panels_table.c.profile_name == clean_prof,
                                    event_ai_panels_table.c.event_key.in_(missing_eks),
                                )
                            )
                        )
                        .mappings()
                        .all()
                    ):
                        ek = str(row["event_key"] or "")
                        cid = str(row.get("chat_id") or "").strip() or "default"
                        ctitle = str(row.get("chat_title") or "").strip()
                        if ctitle and (ek, cid) not in panel_titles:
                            panel_titles[(ek, cid)] = ctitle

        self._run_read_op(_read)
        out: list[tuple[bool, str]] = []
        for r in runs:
            scope_type = str(r.get("scope_type") or "freeform")
            scope_id = str(r.get("scope_id") or "").strip()
            sub_id = str(r.get("sub_id") or "default") or "default"
            if scope_type == "freeform":
                t_row = thread_rows_by_id.get(scope_id) if scope_id else None
                if t_row is not None:
                    if not self._thread_visible_to(t_row, eff_viewer):
                        out.append((False, ""))
                    else:
                        out.append((True, str(t_row.get("title") or "AI Threat Hunt")))
                    continue
                owner = str(r.get("actor_id") or "").strip().lower()
                if owner and norm_viewer and owner != norm_viewer:
                    out.append((False, ""))
                else:
                    out.append((True, scope_id or "Free-Form Chat"))
                continue
            default_title = "Main Triage Chat" if sub_id == "default" else f"Chat {sub_id[:8]}"
            title = (
                queue_titles.get((scope_id, sub_id))
                or panel_titles.get((scope_id, sub_id))
                or default_title
            )
            out.append((True, title))
        return out

    def delete_ai_runs_for_scope(
        self,
        *,
        scope_type: str,
        scope_id: str,
        sub_id: str | None = None,
        profile_name: str | None = None,
    ) -> int:
        clean_type = str(scope_type or "").strip().lower()
        clean_scope = str(scope_id or "").strip()
        if not clean_type or not clean_scope:
            return 0
        self._ensure_ready()
        clean_prof = "" if profile_name == "*" else self._effective_profile(profile_name)

        def _tx(sess: Session) -> int:
            stmt = delete(ai_runs_table).where(
                and_(
                    ai_runs_table.c.scope_type == clean_type,
                    ai_runs_table.c.scope_id == clean_scope,
                )
            )
            if clean_prof:
                stmt = stmt.where(ai_runs_table.c.profile_name == clean_prof)
            if sub_id is not None:
                stmt = stmt.where(ai_runs_table.c.sub_id == (str(sub_id).strip() or "default"))
            res = cast(CursorResult[Any], sess.execute(stmt))
            return int(res.rowcount or 0)

        return self._run_write_tx(_tx)

    def list_profile_share_users(self, profile_name: str | None = None) -> _PyList[dict[str, str]]:
        """Return known analysts/users in the given profile for targeted chat sharing."""
        self._ensure_ready()
        clean_prof = str(profile_name or self.config.profile_name or "default").strip() or "default"
        by_id: dict[str, dict[str, str]] = {}
        with self.session() as sess:
            for r in sess.execute(
                select(
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                )
            ).all():
                aid = normalize_analyst_id(str(r[0] or ""))
                if aid:
                    by_id[aid] = {"analyst_id": aid, "display_name": str(r[1] or "")}
            for r in sess.execute(
                select(user_credentials_table.c.analyst_id)
                .where(user_credentials_table.c.profile_name == clean_prof)
                .distinct()
            ).all():
                aid = normalize_analyst_id(str(r[0] or ""))
                if aid and aid not in by_id:
                    by_id[aid] = {"analyst_id": aid, "display_name": ""}
            for r in sess.execute(
                select(freeform_threads_table.c.owner_id)
                .where(freeform_threads_table.c.profile_name == clean_prof)
                .distinct()
            ).all():
                aid = normalize_analyst_id(str(r[0] or ""))
                if aid and aid not in by_id:
                    by_id[aid] = {"analyst_id": aid, "display_name": ""}
        return sorted(by_id.values(), key=lambda x: x["analyst_id"])

    def get_live_sync_watermark(
        self,
        *,
        viewer_id: str | None = None,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Return compact change signatures for multi-instance PostgreSQL/SQLite live sync."""
        self._ensure_ready()
        prof = self._effective_profile(profile_name)
        eff_viewer = (
            str(viewer_id).strip()
            if viewer_id is not None
            else str(self._config.analyst_id or "").strip()
        )
        norm_viewer = eff_viewer.lower()
        now = time.time()

        def _read(sess: Session) -> dict[str, Any]:
            t_stmt = select(
                freeform_threads_table.c.id,
                freeform_threads_table.c.updated_at,
                freeform_threads_table.c.is_shared,
                freeform_threads_table.c.shared_with_json,
                freeform_threads_table.c.owner_id,
                freeform_threads_table.c.title,
            ).where(freeform_threads_table.c.profile_name == prof)
            if norm_viewer:
                t_stmt = t_stmt.where(
                    or_(
                        func.lower(freeform_threads_table.c.owner_id) == norm_viewer,
                        freeform_threads_table.c.is_shared.is_(True),
                    )
                )
            else:
                t_stmt = t_stmt.where(freeform_threads_table.c.is_shared.is_(True))
            t_stmt = t_stmt.order_by(freeform_threads_table.c.updated_at.desc()).limit(100)
            t_rows = [
                r
                for r in sess.execute(t_stmt).mappings().all()
                if self._thread_visible_to(r, eff_viewer)
            ]

            thread_ids = [str(r["id"]) for r in t_rows]
            msg_counts: dict[str, int] = {}
            if thread_ids:
                cnt_rows = sess.execute(
                    select(
                        freeform_messages_table.c.thread_id,
                        func.count(freeform_messages_table.c.id),
                    )
                    .where(freeform_messages_table.c.thread_id.in_(thread_ids))
                    .group_by(freeform_messages_table.c.thread_id)
                ).all()
                msg_counts = {str(tid): int(cnt) for tid, cnt in cnt_rows}

            qc_rows = (
                sess.execute(
                    select(
                        queue_item_chats_table.c.chat_id,
                        queue_item_chats_table.c.event_key,
                        queue_item_chats_table.c.title,
                        queue_item_chats_table.c.updated_at,
                    )
                    .where(queue_item_chats_table.c.profile_name == prof)
                    .order_by(queue_item_chats_table.c.updated_at.desc())
                    .limit(100)
                )
                .mappings()
                .all()
            )

            panel_rows = sess.execute(
                select(
                    event_ai_panels_table.c.event_key,
                    func.count(event_ai_panels_table.c.entry_id).label("cnt"),
                    func.max(event_ai_panels_table.c.created_at).label("max_cr"),
                )
                .where(event_ai_panels_table.c.profile_name == prof)
                .group_by(event_ai_panels_table.c.event_key)
                .order_by(func.max(event_ai_panels_table.c.created_at).desc())
                .limit(100)
            ).all()

            live_rows = (
                sess.execute(
                    select(chat_live_states_table)
                    .where(
                        and_(
                            chat_live_states_table.c.profile_name == prof,
                            chat_live_states_table.c.expires_at > now,
                        )
                    )
                    .order_by(chat_live_states_table.c.updated_at.asc())
                )
                .mappings()
                .all()
            )

            snap_rows = (
                sess.execute(
                    select(
                        alert_snapshots_table.c.source,
                        alert_snapshots_table.c.timeframe,
                        alert_snapshots_table.c.fetched_at,
                        alert_snapshots_table.c.updated_at,
                    ).where(alert_snapshots_table.c.profile_name == prof)
                )
                .mappings()
                .all()
            )

            lease_rows = (
                sess.execute(
                    select(sync_leases_table).where(
                        and_(
                            sync_leases_table.c.scope == "alert_refresh",
                            sync_leases_table.c.status == "running",
                            sync_leases_table.c.expires_at > now,
                        )
                    )
                )
                .mappings()
                .all()
            )

            fast_poll_rows = (
                sess.execute(
                    select(sync_leases_table).where(
                        sync_leases_table.c.scope == "alert_15m_poll"
                    )
                )
                .mappings()
                .all()
            )

            branding_row = sess.execute(
                select(
                    ui_branding_table.c.updated_at,
                    ui_branding_table.c.updated_by,
                ).where(ui_branding_table.c.profile_name == prof)
            ).first()
            ai_run_rows = (
                sess.execute(
                    select(
                        ai_runs_table.c.run_id,
                        ai_runs_table.c.scope_type,
                        ai_runs_table.c.scope_id,
                        ai_runs_table.c.sub_id,
                        ai_runs_table.c.status,
                        ai_runs_table.c.phase,
                        ai_runs_table.c.active_tool,
                        ai_runs_table.c.updated_at,
                    )
                    .where(
                        and_(
                            ai_runs_table.c.profile_name == prof,
                            or_(
                                ai_runs_table.c.status.in_(("queued", "running", "cancelling")),
                                ai_runs_table.c.updated_at >= (now - 180.0),
                            ),
                        )
                    )
                    .order_by(ai_runs_table.c.updated_at.desc())
                    .limit(100)
                )
                .mappings()
                .all()
            )
            return {
                "threads": {
                    str(r["id"]): (
                        str(r["updated_at"] or ""),
                        bool(r.get("is_shared")),
                        str(r.get("title") or ""),
                        msg_counts.get(str(r["id"]), 0),
                    )
                    for r in t_rows
                },
                "queue_chats": {
                    f"{str(r['event_key'] or '')}::{str(r['chat_id'])}": (
                        str(r["event_key"] or ""),
                        str(r["chat_id"] or ""),
                        str(r["title"] or ""),
                        str(r["updated_at"] or ""),
                    )
                    for r in qc_rows
                },
                "panels": {
                    str(ev_key): (int(cnt or 0), float(max_cr or 0.0))
                    for ev_key, cnt, max_cr in panel_rows
                },
                "live_states": {
                    str(r["live_key"]): self._row_to_live_state(r) for r in live_rows
                },
                "alert_snapshots": {
                    str(r["source"]): (
                        str(r.get("timeframe") or "last_24h"),
                        float(r.get("fetched_at") or 0.0),
                        float(r.get("updated_at") or 0.0),
                    )
                    for r in snap_rows
                },
                "sync_leases": {
                    str(r["lease_key"]): self._row_to_sync_lease(r) for r in lease_rows
                },
                "fast_poll_leases": {
                    str(r["lease_key"]): self._row_to_sync_lease(r) for r in fast_poll_rows
                },
                "ui_branding": (
                    (float(branding_row[0] or 0.0), str(branding_row[1] or ""))
                    if branding_row is not None
                    else None
                ),
                "ai_runs": {
                    str(r["run_id"]): (
                        str(r["scope_type"] or ""),
                        str(r["scope_id"] or ""),
                        str(r["sub_id"] or ""),
                        str(r["status"] or ""),
                        str(r["phase"] or ""),
                        str(r["active_tool"] or ""),
                        float(r["updated_at"] or 0.0),
                    )
                    for r in ai_run_rows
                },
            }

        return self._run_read_op(_read)

    def get_runtime_status_metadata(
        self,
        analyst_id: str | None = None,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Fetch branding, profile summaries, credential count, and tenant count in one DB session."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        clean_id = normalize_analyst_id(analyst_id or "")
        def _read(sess: Session) -> dict[str, Any]:
            branding_row = sess.execute(
                select(
                    ui_branding_table.c.branding_json,
                    ui_branding_table.c.updated_by,
                    ui_branding_table.c.updated_at,
                ).where(ui_branding_table.c.profile_name == prof)
            ).first()
            profile_rows = sess.execute(
                select(
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                    user_profiles_table.c.password_hash,
                ).order_by(user_profiles_table.c.analyst_id)
            ).all()
            cred_count = 0
            if clean_id:
                cred_count = int(
                    sess.execute(
                        select(func.count(user_credentials_table.c.id)).where(
                            and_(
                                user_credentials_table.c.analyst_id == clean_id,
                                user_credentials_table.c.profile_name == prof,
                                user_credentials_table.c.secret_enc != "",
                            )
                        )
                    ).scalar_one()
                    or 0
                )
            tenants_cnt = int(
                sess.execute(
                    select(func.count(discovered_tenants_table.c.tenant_id))
                ).scalar_one()
                or 0
            )
            return {
                "branding_row": branding_row,
                "profile_rows": profile_rows,
                "cred_count": cred_count,
                "tenants_cnt": tenants_cnt,
            }

        meta = self._run_read_op(_read)
        branding_row = meta["branding_row"]
        profile_rows = meta["profile_rows"]
        cred_count = meta["cred_count"]
        tenants_cnt = meta["tenants_cnt"]
        known_profiles = [
            {
                "analyst_id": str(r[0]),
                "display_name": str(r[1] or ""),
                "password_configured": bool(str(r[2] or "").strip()),
            }
            for r in profile_rows
            if r[0]
        ]
        return {
            "branding": self._decode_ui_branding_row(prof, branding_row),
            "any_user_password_configured": any(p["password_configured"] for p in known_profiles),
            "known_user_profiles": known_profiles,
            "user_cred_db_count": cred_count,
            "discovered_tenants_count": min(500, tenants_cnt),
        }

    def get_user_profile_bundle(
        self,
        analyst_id: str,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Fetch user profile, known profiles, RF mapping, and credential metadata in one session."""
        self._ensure_ready()
        clean_id = normalize_analyst_id(analyst_id)
        clean_prof = str(profile_name or self._config.profile_name or "default").strip() or "default"
        with self.session() as sess:
            prof_rows = sess.execute(
                select(
                    user_profiles_table.c.analyst_id,
                    user_profiles_table.c.display_name,
                    user_profiles_table.c.password_hash,
                    user_profiles_table.c.splunk_es_user,
                    user_profiles_table.c.rf_user,
                    user_profiles_table.c.token_expiry_warn_days,
                    user_profiles_table.c.created_at,
                    user_profiles_table.c.updated_at,
                ).order_by(user_profiles_table.c.analyst_id)
            ).all()
            rf_row = (
                sess.execute(
                    select(rf_user_mappings_table).where(
                        and_(
                            rf_user_mappings_table.c.analyst_id == clean_id,
                            rf_user_mappings_table.c.instance_id == "primary",
                        )
                    )
                )
                .mappings()
                .first()
                if clean_id
                else None
            )
            cred_rows = (
                sess.execute(
                    select(
                        user_credentials_table.c.profile_name,
                        user_credentials_table.c.service,
                        user_credentials_table.c.instance_id,
                        user_credentials_table.c.username,
                        user_credentials_table.c.secret_enc,
                        user_credentials_table.c.input_at,
                        user_credentials_table.c.expires_at,
                        user_credentials_table.c.updated_at,
                    )
                    .where(user_credentials_table.c.analyst_id == clean_id)
                    .order_by(
                        user_credentials_table.c.profile_name,
                        user_credentials_table.c.service,
                        user_credentials_table.c.instance_id,
                    )
                ).all()
                if clean_id
                else []
            )

        known_profiles: list[dict[str, Any]] = []
        active_profile: dict[str, Any] | None = None
        for r in prof_rows:
            aid = str(r[0] or "")
            if not aid:
                continue
            item_p = {
                "analyst_id": aid,
                "display_name": str(r[1] or ""),
                "password_configured": bool(str(r[2] or "").strip()),
                "splunk_es_user": str(r[3] or ""),
                "rf_user": str(r[4] or ""),
                "token_expiry_warn_days": int(r[5] if r[5] is not None else 14),
                "created_at": float(r[6] or 0.0),
                "updated_at": float(r[7] or 0.0),
            }
            known_profiles.append(item_p)
            if clean_id and aid == clean_id:
                active_profile = item_p

        raw_creds: list[dict[str, Any]] = []
        other_by_prof: dict[str, dict[str, Any]] = {}
        for r in cred_rows:
            pname = str(r[0] or "default").strip() or "default"
            enc = str(r[4] or "")
            if pname == clean_prof:
                raw_creds.append(
                    {
                        "profile_name": clean_prof,
                        "service": str(r[1]),
                        "instance_id": str(r[2]),
                        "username": str(r[3] or ""),
                        "cred_configured": bool(enc),
                        "input_at": float(r[5] or 0.0),
                        "expires_at": float(r[6]) if r[6] is not None else None,
                        "updated_at": float(r[7] or 0.0),
                    }
                )
            elif enc.strip():
                rec = other_by_prof.setdefault(
                    pname, {"profile_name": pname, "count": 0, "services": []}
                )
                rec["count"] = int(rec["count"]) + 1
                svc = str(r[1] or "").strip()
                if svc and svc not in rec["services"]:
                    rec["services"].append(svc)

        return {
            "any_user_password_configured": any(
                bool(p.get("password_configured")) for p in known_profiles
            ),
            "known_user_profiles": known_profiles,
            "profile": active_profile,
            "rf_user_mapping": self._row_to_rf_user_mapping(rf_row) if rf_row is not None else None,
            "raw_creds": raw_creds,
            "other_profiles_with_credentials": list(other_by_prof.values()),
        }

    def get_cluster_status_snapshot(
        self,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Fetch sync leases, peers, snapshot ages, and live chat states in a single session."""
        now = time.time()
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        with self.session() as sess:
            lease_rows = (
                sess.execute(
                    select(sync_leases_table).order_by(sync_leases_table.c.started_at.asc())
                )
                .mappings()
                .all()
            )
            snap_rows = (
                sess.execute(
                    select(
                        alert_snapshots_table.c.source,
                        alert_snapshots_table.c.timeframe,
                        alert_snapshots_table.c.fetched_at,
                        alert_snapshots_table.c.updated_at,
                    ).where(alert_snapshots_table.c.profile_name == clean_prof)
                )
                .mappings()
                .all()
            )
            live_rows = (
                sess.execute(
                    select(chat_live_states_table)
                    .where(
                        and_(
                            chat_live_states_table.c.profile_name == clean_prof,
                            chat_live_states_table.c.expires_at > now,
                        )
                    )
                    .order_by(chat_live_states_table.c.updated_at.asc())
                )
                .mappings()
                .all()
            )

        all_leases = [self._row_to_sync_lease(r) for r in lease_rows]
        peers = [
            lease
            for lease in all_leases
            if lease["scope"] == "peer_heartbeat"
            and lease["status"] == "alive"
            and lease["expires_at"] > now
        ]
        peers.sort(key=lambda r: (float(r.get("started_at") or 0.0), str(r.get("instance_id") or "")))
        return {
            "peers": peers,
            "all_leases": all_leases,
            "alert_snapshots": {
                str(r["source"]): (
                    str(r.get("timeframe") or "last_24h"),
                    float(r.get("fetched_at") or 0.0),
                    float(r.get("updated_at") or 0.0),
                )
                for r in snap_rows
            },
            "live_states": [self._row_to_live_state(r) for r in live_rows],
        }

    @staticmethod
    def _row_to_sync_lease(row: Any) -> dict[str, Any]:
        return {
            "lease_key": str(row.get("lease_key") or ""),
            "scope": str(row.get("scope") or "alert_refresh"),
            "source": str(row.get("source") or ""),
            "timeframe": str(row.get("timeframe") or "last_24h"),
            "holder_id": str(row.get("holder_id") or ""),
            "workstation_id": str(row.get("workstation_id") or ""),
            "instance_id": str(row.get("instance_id") or ""),
            "status": str(row.get("status") or "idle"),
            "started_at": float(row.get("started_at") or 0.0),
            "updated_at": float(row.get("updated_at") or 0.0),
            "expires_at": float(row.get("expires_at") or 0.0),
            "last_fetched_at": float(row.get("last_fetched_at") or 0.0),
            "error_message": str(row.get("error_message") or ""),
        }

    def get_sync_lease(self, lease_key: str) -> dict[str, Any] | None:
        """Return the current sync lease record for ``lease_key`` or ``None``."""
        clean_key = str(lease_key or "").strip()[:128]
        if not clean_key:
            return None
        self._ensure_ready()
        with self.session() as sess:
            row = (
                sess.execute(
                    select(sync_leases_table).where(sync_leases_table.c.lease_key == clean_key)
                )
                .mappings()
                .first()
            )
        return self._row_to_sync_lease(row) if row is not None else None

    def list_sync_leases(self, *, scope: str | None = None) -> _PyList[dict[str, Any]]:
        """Return all sync lease records optionally filtered by ``scope``."""
        self._ensure_ready()
        stmt = select(sync_leases_table)
        if scope is not None:
            stmt = stmt.where(sync_leases_table.c.scope == str(scope).strip())
        stmt = stmt.order_by(sync_leases_table.c.started_at.asc())
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_sync_lease(r) for r in rows]

    def list_active_sync_leases(self, *, scope: str | None = None) -> _PyList[dict[str, Any]]:
        """Return all non-expired active (running) sync leases."""
        now = time.time()
        self._ensure_ready()
        stmt = select(sync_leases_table).where(
            and_(
                sync_leases_table.c.status == "running",
                sync_leases_table.c.expires_at > now,
            )
        )
        if scope is not None:
            stmt = stmt.where(sync_leases_table.c.scope == str(scope).strip())
        stmt = stmt.order_by(sync_leases_table.c.started_at.asc())
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_sync_lease(r) for r in rows]

    def try_acquire_sync_lease(
        self,
        lease_key: str,
        *,
        scope: str = "alert_refresh",
        source: str = "",
        timeframe: str = "last_24h",
        holder_id: str = "",
        workstation_id: str = "",
        instance_id: str = "",
        ttl_seconds: float = 60.0,
    ) -> tuple[bool, dict[str, Any]]:
        """Atomically acquire or renew a distributed sync lease across DB clients."""
        clean_key = str(lease_key or "").strip()[:128]
        if not clean_key:
            return False, {}
        clean_scope = str(scope or "alert_refresh").strip()[:64] or "alert_refresh"
        clean_src = str(source or "").strip()[:64]
        clean_tf = str(timeframe or "last_24h").strip()[:64] or "last_24h"
        clean_holder = str(holder_id or self._config.analyst_id or "").strip()[:128]
        clean_ws = str(workstation_id or self._config.workstation_id or "").strip()[:128]
        clean_inst = str(instance_id or "").strip()[:128]
        ttl = max(5.0, min(float(ttl_seconds), 600.0))
        self._ensure_ready()

        def _attempt_tx(sess: Session) -> tuple[bool, dict[str, Any]]:
            now = time.time()
            sel = select(sync_leases_table).where(sync_leases_table.c.lease_key == clean_key)
            if self._dialect in ("postgres", "mysql"):
                sel = sel.with_for_update()
            existing = sess.execute(sel).mappings().first()

            if existing is None:
                vals = {
                    "lease_key": clean_key,
                    "scope": clean_scope,
                    "source": clean_src,
                    "timeframe": clean_tf,
                    "holder_id": clean_holder,
                    "workstation_id": clean_ws,
                    "instance_id": clean_inst,
                    "status": "running",
                    "started_at": now,
                    "updated_at": now,
                    "expires_at": now + ttl,
                    "last_fetched_at": 0.0,
                    "error_message": "",
                }
                sess.execute(insert(sync_leases_table).values(**vals))
                return True, self._row_to_sync_lease(vals)

            cur = self._row_to_sync_lease(existing)
            is_held_by_other = (
                cur["status"] == "running"
                and cur["expires_at"] > now
                and (not clean_inst or cur["instance_id"] != clean_inst)
            )
            if is_held_by_other:
                return False, cur

            upd = {
                "scope": clean_scope,
                "source": clean_src,
                "timeframe": clean_tf,
                "holder_id": clean_holder,
                "workstation_id": clean_ws,
                "instance_id": clean_inst,
                "status": "running",
                "started_at": now,
                "updated_at": now,
                "expires_at": now + ttl,
                "error_message": "",
            }
            sess.execute(
                update(sync_leases_table)
                .where(sync_leases_table.c.lease_key == clean_key)
                .values(**upd)
            )
            merged = {**cur, **upd}
            return True, merged

        try:
            return self._run_write_tx(_attempt_tx)
        except IntegrityError:
            # Concurrent insert on Postgres/MySQL: row now exists, retry once with FOR UPDATE.
            return self._run_write_tx(_attempt_tx)

    def release_sync_lease(
        self,
        lease_key: str,
        *,
        instance_id: str = "",
        status: str = "idle",
        last_fetched_at: float | None = None,
        error_message: str = "",
    ) -> bool:
        """Release a distributed sync lease if owned by ``instance_id`` (or forced)."""
        clean_key = str(lease_key or "").strip()[:128]
        if not clean_key:
            return False
        clean_inst = str(instance_id or "").strip()[:128]
        clean_status = str(status or "idle").strip()[:32] or "idle"
        safe_err = str(redact_sensitive_data(error_message or ""))[:1000]
        now = time.time()
        self._ensure_ready()

        def _tx(sess: Session) -> bool:
            stmt = (
                update(sync_leases_table)
                .where(sync_leases_table.c.lease_key == clean_key)
            )
            if clean_inst:
                stmt = stmt.where(sync_leases_table.c.instance_id == clean_inst)
            vals: dict[str, Any] = {
                "status": clean_status,
                "updated_at": now,
                "expires_at": 0.0,
                "error_message": safe_err,
            }
            if last_fetched_at is not None:
                vals["last_fetched_at"] = float(last_fetched_at)
            res = cast(CursorResult[Any], sess.execute(stmt.values(**vals)))
            return int(res.rowcount or 0) > 0

        return self._run_write_tx(_tx)

    def upsert_sync_peer_heartbeat(
        self,
        instance_id: str,
        *,
        holder_id: str = "",
        workstation_id: str = "",
        ttl_seconds: float = 45.0,
    ) -> dict[str, Any]:
        """Register or renew this runtime instance as an active cluster peer."""
        clean_inst = str(instance_id or "").strip()[:128]
        if not clean_inst:
            return {}
        lease_key = f"peer:{clean_inst}"[:128]
        clean_holder = str(holder_id or self._config.analyst_id or "").strip()[:128]
        clean_ws = str(workstation_id or self._config.workstation_id or "").strip()[:128]
        ttl = max(10.0, min(float(ttl_seconds), 300.0))
        self._ensure_ready()

        def _tx(sess: Session) -> dict[str, Any]:
            now = time.time()
            sel = select(sync_leases_table).where(sync_leases_table.c.lease_key == lease_key)
            if self._dialect in ("postgres", "mysql"):
                sel = sel.with_for_update()
            existing = sess.execute(sel).mappings().first()
            if existing is None:
                vals = {
                    "lease_key": lease_key,
                    "scope": "peer_heartbeat",
                    "source": "",
                    "timeframe": "",
                    "holder_id": clean_holder,
                    "workstation_id": clean_ws,
                    "instance_id": clean_inst,
                    "status": "alive",
                    "started_at": now,
                    "updated_at": now,
                    "expires_at": now + ttl,
                    "last_fetched_at": 0.0,
                    "error_message": "",
                }
                sess.execute(insert(sync_leases_table).values(**vals))
                return self._row_to_sync_lease(vals)
            upd = {
                "scope": "peer_heartbeat",
                "holder_id": clean_holder,
                "workstation_id": clean_ws,
                "status": "alive",
                "updated_at": now,
                "expires_at": now + ttl,
            }
            sess.execute(
                update(sync_leases_table)
                .where(sync_leases_table.c.lease_key == lease_key)
                .values(**upd)
            )
            return {**self._row_to_sync_lease(existing), **upd}

        try:
            return self._run_write_tx(_tx)
        except IntegrityError:
            return self._run_write_tx(_tx)

    def remove_sync_peer_heartbeat(self, instance_id: str) -> bool:
        """Remove this instance's peer heartbeat row on clean shutdown."""
        clean_inst = str(instance_id or "").strip()[:128]
        if not clean_inst:
            return False
        lease_key = f"peer:{clean_inst}"[:128]
        self._ensure_ready()

        def _tx(sess: Session) -> bool:
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(sync_leases_table).where(sync_leases_table.c.lease_key == lease_key)
                ),
            )
            return int(res.rowcount or 0) > 0

        return self._run_write_tx(_tx)

    def list_active_sync_peers(self) -> _PyList[dict[str, Any]]:
        """List active connected instances in deterministic round-robin order."""
        now = time.time()
        self._ensure_ready()
        stmt = (
            select(sync_leases_table)
            .where(
                and_(
                    sync_leases_table.c.scope == "peer_heartbeat",
                    sync_leases_table.c.status == "alive",
                    sync_leases_table.c.expires_at > now,
                )
            )
            .order_by(sync_leases_table.c.started_at.asc(), sync_leases_table.c.instance_id.asc())
        )
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_sync_lease(r) for r in rows]
