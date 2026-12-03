"""StorageManager domain repository mixin: AIRunsRepoMixin."""

from __future__ import annotations

import hashlib
import json
import logging
import time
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
from sqlalchemy.orm import Session

from soclens.agent.audit import redact_sensitive_data
from soclens.storage_repos.engine_base import (
    _dialect_insert,
)
from soclens.storage_repos.freeform_chats_repo import FreeformChatsRepoMixin
from soclens.storage_repos.tables import (
    ai_runs_table,
    chat_live_states_table,
    event_ai_panels_table,
    freeform_threads_table,
    queue_item_chats_table,
)

_PyList = list
_T = TypeVar("_T")
logger = logging.getLogger("soclens.storage_repos")


class AIRunsRepoMixin(FreeformChatsRepoMixin):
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
            "persona_id": str(row.get("persona_id") or ""),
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
        persona_id: str | None = None,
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
            if (
                existing is not None
                and str(existing["status"] or "") in ("completed", "cancelled", "error")
                and clean_status in ("queued", "running", "cancelling")
            ):
                return self._row_to_ai_run(existing)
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
                "persona_id": (
                    str(persona_id).strip()[:128]
                    if persona_id is not None
                    else (str(existing.get("persona_id") or "") if existing else "")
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

