"""StorageManager domain repository mixin: EventsAuditPolicyMixin."""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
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

from soclens.agent.audit import VALID_AUDIT_EVENT_TYPES, AuditEntry, redact_sensitive_data
from soclens.storage_repos.alerts_mappings import AlertsMappingsMixin
from soclens.storage_repos.engine_base import (
    _dedupe_iocs,
    _dialect_insert,
    _extract_iocs_from_value,
    _json_dumps_safe,
    _now_iso,
    _parse_json_list_safe,
    _parse_timestamp_epoch,
    _upsert_chunk_size,
)
from soclens.storage_repos.tables import (
    ai_policies_table,
    audit_logs_table,
    event_ai_panels_table,
    normalize_ui_branding,
    queue_item_chats_table,
    ui_branding_table,
    unique_events_table,
    validate_ui_branding_input,
    workspace_layouts_table,
)

_PyList = list
_T = TypeVar("_T")
logger = logging.getLogger("soclens.storage_repos")

class EventsAuditPolicyMixin(AlertsMappingsMixin):
    # Unique Events & Event AI Panels
    # ------------------------------------------------------------------

    @staticmethod
    def _sanitize_event_payload(event_dict: Mapping[str, Any]) -> dict[str, Any]:
        redacted_raw = redact_sensitive_data(dict(event_dict))
        return dict(redacted_raw) if isinstance(redacted_raw, Mapping) else {}

    def get_existing_unique_event_keys(self, event_keys: Sequence[str]) -> set[str]:
        """Return subset of ``event_keys`` already present in ``unique_events``."""
        clean_keys = [str(k or "").strip() for k in event_keys if str(k or "").strip()]
        if not clean_keys:
            return set()
        self._ensure_ready()
        found: set[str] = set()
        with self.session() as sess:
            for start in range(0, len(clean_keys), 500):
                chunk = clean_keys[start : start + 500]
                for row in sess.execute(
                    select(unique_events_table.c.event_key).where(
                        unique_events_table.c.event_key.in_(chunk)
                    )
                ).all():
                    found.add(str(row[0]))
        return found

    def upsert_unique_event(
        self,
        event_dict: Mapping[str, Any],
        *,
        updated_at: float | None = None,
    ) -> bool:
        """Upsert a ``UniqueEvent`` dictionary. Returns ``True`` if newly inserted."""
        self._ensure_ready()
        clean = self._sanitize_event_payload(event_dict)
        ev_key = str(clean.get("event_key") or "").strip()
        if not ev_key:
            return False
        now = float(updated_at) if updated_at is not None else time.time()
        meta_raw = clean.get("metadata")
        meta = dict(meta_raw) if isinstance(meta_raw, Mapping) else {}
        meta.pop("images", None)

        clean_src = str(clean.get("source_kind") or "event")
        deduped_iocs: list[tuple[str, str, str, str]] = []
        for ind_raw, ind_type in _dedupe_iocs(_extract_iocs_from_value(clean)):
            raw_ind = str(ind_raw or "").strip()[:512]
            norm_ind = raw_ind.lower()
            clean_type = str(ind_type or "").strip().lower()[:32] or "ioc"
            if norm_ind and clean_type:
                deduped_iocs.append((norm_ind, raw_ind, clean_type, ev_key))

        def _tx(sess: Session) -> bool:
            existing = sess.execute(
                select(unique_events_table.c.event_key).where(
                    unique_events_table.c.event_key == ev_key
                )
            ).first()
            values = {
                "source_kind": str(clean.get("source_kind") or "")[:64],
                "native_id": str(clean.get("native_id") or "")[:256],
                "scope": str(clean.get("scope") or "default")[:128],
                "title": str(clean.get("title") or ""),
                "severity": str(clean.get("severity") or "")[:64],
                "status": str(clean.get("status") or "")[:64],
                "event_timestamp": str(clean.get("timestamp") or "")[:64],
                "summary": str(clean.get("summary") or ""),
                "metadata_json": _json_dumps_safe(meta),
                "updated_at": now,
            }
            if existing is None:
                sess.execute(insert(unique_events_table).values(event_key=ev_key, **values))
                inserted = True
            else:
                sess.execute(
                    update(unique_events_table)
                    .where(unique_events_table.c.event_key == ev_key)
                    .values(**values)
                )
                inserted = False
            if deduped_iocs and self._dialect in ("postgres", "sqlite"):
                self._bulk_upsert_ioc_sightings(sess, clean_src, deduped_iocs, now, False)
            return inserted

        is_new = self._run_write_tx(_tx)

        if deduped_iocs and self._dialect not in ("postgres", "sqlite"):
            for _norm, ind_raw, clean_type, _ek in deduped_iocs:
                self.upsert_ioc_sighting(
                    indicator=ind_raw,
                    indicator_type=clean_type,
                    source=clean_src,
                    event_key=ev_key,
                    seen_at=now,
                )
        return is_new

    def mark_events_seen_batch(self, events: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        """Insert unseen events in batch; return newly inserted event dicts."""
        self._ensure_ready()
        if not events:
            return []
        now = time.time()
        candidates: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        seen_in_batch: set[str] = set()
        for raw_ev in events:
            clean = self._sanitize_event_payload(raw_ev)
            ev_key = str(clean.get("event_key") or "").strip()
            if not ev_key or ev_key in seen_in_batch:
                continue
            seen_in_batch.add(ev_key)
            meta_raw = clean.get("metadata")
            meta = dict(meta_raw) if isinstance(meta_raw, Mapping) else {}
            meta.pop("images", None)
            row_vals = {
                "event_key": ev_key,
                "source_kind": str(clean.get("source_kind") or "")[:64],
                "native_id": str(clean.get("native_id") or "")[:256],
                "scope": str(clean.get("scope") or "default")[:128],
                "title": str(clean.get("title") or ""),
                "severity": str(clean.get("severity") or "")[:64],
                "status": str(clean.get("status") or "")[:64],
                "event_timestamp": str(clean.get("timestamp") or "")[:64],
                "summary": str(clean.get("summary") or ""),
                "metadata_json": _json_dumps_safe(meta),
                "updated_at": now,
            }
            candidates.append((ev_key, clean, row_vals))

        if not candidates:
            return []

        candidate_keys = [c[0] for c in candidates]

        def _tx(sess: Session) -> list[dict[str, Any]]:
            existing_keys: set[str] = set()
            for start in range(0, len(candidate_keys), 500):
                chunk_keys = candidate_keys[start : start + 500]
                for r in sess.execute(
                    select(unique_events_table.c.event_key).where(
                        unique_events_table.c.event_key.in_(chunk_keys)
                    )
                ).all():
                    existing_keys.add(str(r[0]))
            to_insert: list[dict[str, Any]] = []
            newly_seen: list[dict[str, Any]] = []
            for ev_key, clean, row_vals in candidates:
                if ev_key in existing_keys:
                    continue
                existing_keys.add(ev_key)
                to_insert.append(row_vals)
                newly_seen.append(clean)
            if to_insert:
                sess.execute(insert(unique_events_table), to_insert)
            return newly_seen

        return self._run_write_tx(_tx)

    def add_event_panel(
        self,
        event_key: str,
        panel_dict: Mapping[str, Any],
        *,
        event_dict: Mapping[str, Any] | None = None,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Insert or update an Event AI panel entry (idempotent by ``entry_id``)."""
        self._ensure_ready()
        clean_key = str(event_key or "").strip()
        if not clean_key:
            raise ValueError("event_key must be non-empty.")
        if event_dict is not None:
            self.upsert_unique_event(event_dict)

        redacted_raw = redact_sensitive_data(dict(panel_dict))
        clean = dict(redacted_raw) if isinstance(redacted_raw, Mapping) else {}
        entry_id = str(clean.get("entry_id") or "").strip() or uuid.uuid4().hex[:16]
        panel_ts = str(clean.get("timestamp") or "").strip() or datetime.now(UTC).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        created_at = _parse_timestamp_epoch(panel_ts, fallback=time.time())
        tool_calls = clean.get("tool_calls")
        blocked_actions = clean.get("blocked_actions")
        raw_thinking = clean.get("thinking_steps")
        thinking_steps = (
            [str(item) for item in raw_thinking if isinstance(item, str) and item.strip()]
            if isinstance(raw_thinking, list)
            else []
        )

        chat_id = str(clean.get("chat_id") or "").strip()[:128]
        chat_title = str(clean.get("chat_title") or "").strip()[:256]
        analyst_id = (
            str(clean.get("analyst_id") or "").strip() or str(self._config.analyst_id or "").strip()
        )[:128]
        clean_prof = self._effective_profile(profile_name)
        now_iso = _now_iso()

        row_values = {
            "profile_name": clean_prof,
            "event_key": clean_key,
            "run_id": str(clean.get("run_id") or "")[:128],
            "panel_timestamp": panel_ts[:64],
            "created_at": created_at,
            "mode": str(clean.get("mode") or "ask_only")[:64],
            "provider": str(clean.get("provider") or "")[:64],
            "model": str(clean.get("model") or "")[:128],
            "question": str(clean.get("question") or ""),
            "answer_markdown": str(clean.get("answer_markdown") or ""),
            "tool_calls_json": _json_dumps_safe(
                list(tool_calls) if isinstance(tool_calls, list) else []
            ),
            "blocked_actions_json": _json_dumps_safe(
                list(blocked_actions) if isinstance(blocked_actions, list) else []
            ),
            "thinking_json": _json_dumps_safe(thinking_steps),
            "status": str(clean.get("status") or "completed")[:64],
            "auto_triggered": bool(clean.get("auto_triggered", False)),
            "error": str(clean.get("error") or ""),
            "chat_id": chat_id,
            "chat_title": chat_title,
            "analyst_id": analyst_id,
            "persona_id": str(clean.get("persona_id") or "").strip()[:128],
        }
        def _tx(sess: Session) -> None:
            existing = sess.execute(
                select(event_ai_panels_table.c.entry_id).where(
                    event_ai_panels_table.c.entry_id == entry_id
                )
            ).first()
            if existing is None:
                # Ensure deterministic insertion ordering when multiple panels are
                # recorded within the same 1-second ISO timestamp window.
                same_sec_rows = sess.execute(
                    select(event_ai_panels_table.c.created_at)
                    .where(
                        and_(
                            event_ai_panels_table.c.profile_name == clean_prof,
                            event_ai_panels_table.c.event_key == clean_key,
                            event_ai_panels_table.c.created_at >= created_at,
                            event_ai_panels_table.c.created_at < created_at + 0.999,
                        )
                    )
                    .order_by(event_ai_panels_table.c.created_at.desc())
                    .limit(1)
                ).first()
                if same_sec_rows is not None and same_sec_rows[0] is not None:
                    row_values["created_at"] = min(
                        created_at + 0.999,
                        max(created_at, float(same_sec_rows[0]) + 1e-4),
                    )
                sess.execute(
                    insert(event_ai_panels_table).values(entry_id=entry_id, **row_values)
                )
            else:
                sess.execute(
                    update(event_ai_panels_table)
                    .where(
                        and_(
                            event_ai_panels_table.c.entry_id == entry_id,
                            event_ai_panels_table.c.profile_name == clean_prof,
                        )
                    )
                    .values(**row_values)
                )
            if chat_id:
                existing_chat = sess.execute(
                    select(queue_item_chats_table.c.chat_id).where(
                        and_(
                            queue_item_chats_table.c.profile_name == clean_prof,
                            queue_item_chats_table.c.event_key == clean_key,
                            queue_item_chats_table.c.chat_id == chat_id,
                        )
                    )
                ).first()
                eff_title = chat_title or (
                    "Main Triage Chat" if chat_id == "default" else f"Chat {chat_id[:8]}"
                )
                if existing_chat is None:
                    sess.execute(
                        insert(queue_item_chats_table).values(
                            profile_name=clean_prof,
                            chat_id=chat_id,
                            event_key=clean_key,
                            title=eff_title,
                            created_by=analyst_id,
                            created_at=now_iso,
                            updated_at=now_iso,
                        )
                    )
                else:
                    chat_upd: dict[str, Any] = {"updated_at": now_iso}
                    if chat_title:
                        chat_upd["title"] = chat_title
                    sess.execute(
                        update(queue_item_chats_table)
                        .where(
                            and_(
                                queue_item_chats_table.c.profile_name == clean_prof,
                                queue_item_chats_table.c.event_key == clean_key,
                                queue_item_chats_table.c.chat_id == chat_id,
                            )
                        )
                        .values(**chat_upd)
                    )

        self._run_write_tx(_tx)
        return {
            "entry_id": entry_id,
            "run_id": row_values["run_id"],
            "timestamp": panel_ts,
            "mode": row_values["mode"],
            "provider": row_values["provider"],
            "model": row_values["model"],
            "question": row_values["question"],
            "answer_markdown": row_values["answer_markdown"],
            "tool_calls": list(tool_calls) if isinstance(tool_calls, list) else [],
            "blocked_actions": list(blocked_actions) if isinstance(blocked_actions, list) else [],
            "thinking_steps": thinking_steps,
            "status": row_values["status"],
            "auto_triggered": row_values["auto_triggered"],
            "error": row_values["error"],
            "chat_id": chat_id,
            "chat_title": chat_title,
            "analyst_id": analyst_id,
            "persona_id": str(clean.get("persona_id") or "").strip()[:128],
        }

    @staticmethod
    def _row_to_event_panel(row: Mapping[Any, Any]) -> dict[str, Any]:
        try:
            tcs = json.loads(row.get("tool_calls_json") or "[]")
        except ValueError:
            tcs = []
        try:
            blks = json.loads(row.get("blocked_actions_json") or "[]")
        except ValueError:
            blks = []
        th_steps = _parse_json_list_safe(row.get("thinking_json") or "[]")
        return {
            "entry_id": row["entry_id"],
            "run_id": row["run_id"],
            "timestamp": row["panel_timestamp"],
            "mode": row["mode"],
            "provider": row["provider"],
            "model": row["model"],
            "question": row["question"],
            "answer_markdown": row["answer_markdown"],
            "tool_calls": tcs if isinstance(tcs, list) else [],
            "blocked_actions": blks if isinstance(blks, list) else [],
            "thinking_steps": [str(item) for item in th_steps if isinstance(item, str) and item.strip()],
            "status": row["status"],
            "auto_triggered": bool(row["auto_triggered"]),
            "error": row["error"],
            "chat_id": str(row.get("chat_id") or ""),
            "chat_title": str(row.get("chat_title") or ""),
            "analyst_id": str(row.get("analyst_id") or ""),
            "persona_id": str(row.get("persona_id") or ""),
        }

    def get_event_panels_map(
        self,
        event_keys: Sequence[str],
        *,
        chat_id: str | None = None,
        profile_name: str | None = None,
    ) -> dict[str, list[dict[str, Any]]]:
        """Batch-fetch persisted Event AI panels keyed by ``event_key`` in one session."""
        clean_keys = list(dict.fromkeys(str(k or "").strip() for k in event_keys if str(k or "").strip()))
        out: dict[str, list[dict[str, Any]]] = {k: [] for k in clean_keys}
        if not clean_keys:
            return out
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        all_rows: list[Mapping[Any, Any]] = []
        with self.session() as sess:
            for start in range(0, len(clean_keys), 400):
                chunk = clean_keys[start : start + 400]
                stmt = select(event_ai_panels_table).where(
                    and_(
                        event_ai_panels_table.c.profile_name == clean_prof,
                        event_ai_panels_table.c.event_key.in_(chunk),
                    )
                )
                if chat_id is not None:
                    clean_cid = str(chat_id or "").strip()
                    if clean_cid in ("", "default"):
                        stmt = stmt.where(
                            or_(
                                event_ai_panels_table.c.chat_id == "",
                                event_ai_panels_table.c.chat_id == "default",
                            )
                        )
                    else:
                        stmt = stmt.where(event_ai_panels_table.c.chat_id == clean_cid)
                stmt = stmt.order_by(
                    event_ai_panels_table.c.created_at.asc(),
                    event_ai_panels_table.c.entry_id.asc(),
                )
                all_rows.extend(sess.execute(stmt).mappings().all())
        for row in all_rows:
            ek = str(row.get("event_key") or "").strip()
            if ek in out:
                out[ek].append(self._row_to_event_panel(row))
        return out

    def get_event_panels(
        self,
        event_key: str,
        *,
        chat_id: str | None = None,
        profile_name: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return persisted Event AI panels for ``event_key`` (optionally scoped to ``chat_id``)."""
        clean_key = str(event_key or "").strip()
        if not clean_key:
            return []
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        stmt = select(event_ai_panels_table).where(
            and_(
                event_ai_panels_table.c.profile_name == clean_prof,
                event_ai_panels_table.c.event_key == clean_key,
            )
        )
        if chat_id is not None:
            clean_cid = str(chat_id or "").strip()
            if clean_cid in ("", "default"):
                stmt = stmt.where(
                    or_(
                        event_ai_panels_table.c.chat_id == "",
                        event_ai_panels_table.c.chat_id == "default",
                    )
                )
            else:
                stmt = stmt.where(event_ai_panels_table.c.chat_id == clean_cid)
        stmt = stmt.order_by(
            event_ai_panels_table.c.created_at.asc(),
            event_ai_panels_table.c.entry_id.asc(),
        )
        with self.session() as sess:
            rows = sess.execute(stmt).mappings().all()
        return [self._row_to_event_panel(row) for row in rows]

    def list_queue_item_chats(
        self,
        event_key: str,
        *,
        profile_name: str | None = None,
    ) -> list[dict[str, Any]]:
        """List unified team chats attached to a queue item ``event_key``."""
        clean_key = str(event_key or "").strip()
        if not clean_key:
            return []
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        with self.session() as sess:
            chat_rows = list(
                sess.execute(
                    select(queue_item_chats_table)
                    .where(
                        and_(
                            queue_item_chats_table.c.profile_name == clean_prof,
                            queue_item_chats_table.c.event_key == clean_key,
                        )
                    )
                    .order_by(
                        queue_item_chats_table.c.created_at.asc(),
                        queue_item_chats_table.c.chat_id.asc(),
                    )
                )
                .mappings()
                .all()
            )
            panel_rows = list(
                sess.execute(
                    select(
                        event_ai_panels_table.c.chat_id,
                        event_ai_panels_table.c.chat_title,
                        event_ai_panels_table.c.analyst_id,
                        event_ai_panels_table.c.panel_timestamp,
                    ).where(
                        and_(
                            event_ai_panels_table.c.profile_name == clean_prof,
                            event_ai_panels_table.c.event_key == clean_key,
                        )
                    )
                )
                .mappings()
                .all()
            )

        counts_by_cid: dict[str, int] = {}
        last_ts_by_cid: dict[str, str] = {}
        first_author_by_cid: dict[str, str] = {}
        inferred_title_by_cid: dict[str, str] = {}
        for pr in panel_rows:
            raw_cid = str(pr.get("chat_id") or "").strip()
            norm_cid = raw_cid if raw_cid else "default"
            counts_by_cid[norm_cid] = counts_by_cid.get(norm_cid, 0) + 1
            ts_str = str(pr.get("panel_timestamp") or "")
            if ts_str > last_ts_by_cid.get(norm_cid, ""):
                last_ts_by_cid[norm_cid] = ts_str
            if norm_cid not in first_author_by_cid and pr.get("analyst_id"):
                first_author_by_cid[norm_cid] = str(pr["analyst_id"])
            if norm_cid not in inferred_title_by_cid and pr.get("chat_title"):
                inferred_title_by_cid[norm_cid] = str(pr["chat_title"])

        out: list[dict[str, Any]] = []
        seen_cids: set[str] = set()
        for cr in chat_rows:
            cid = str(cr["chat_id"])
            seen_cids.add(cid)
            out.append(
                {
                    "chat_id": cid,
                    "event_key": str(cr["event_key"]),
                    "title": str(cr["title"] or "Main Triage Chat"),
                    "created_by": str(cr["created_by"] or ""),
                    "persona_id": str(cr.get("persona_id") or ""),
                    "created_at": str(cr["created_at"] or ""),
                    "updated_at": str(cr["updated_at"] or last_ts_by_cid.get(cid, "")),
                    "panel_count": counts_by_cid.get(cid, 0),
                }
            )
        # Ensure legacy panels with empty chat_id or missing metadata rows appear as chat tabs
        for cid, cnt in counts_by_cid.items():
            if cid in seen_cids:
                continue
            default_title = "Main Triage Chat" if cid == "default" else (inferred_title_by_cid.get(cid) or f"Chat {cid[:8]}")
            item = {
                "chat_id": cid,
                "event_key": clean_key,
                "title": default_title,
                "created_by": first_author_by_cid.get(cid, ""),
                "created_at": "",
                "updated_at": last_ts_by_cid.get(cid, ""),
                "panel_count": cnt,
            }
            if cid == "default":
                out.insert(0, item)
            else:
                out.append(item)
        return out

    def create_queue_item_chat(
        self,
        event_key: str,
        *,
        chat_id: str | None = None,
        title: str = "",
        created_by: str = "",
        persona_id: str = "",
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Create a named unified queue chat thread attached to ``event_key``."""
        clean_key = str(event_key or "").strip()
        if not clean_key:
            raise ValueError("event_key must be non-empty.")
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        clean_cid = (
            str(chat_id).strip()[:128]
            if chat_id is not None and str(chat_id).strip()
            else f"qchat-{uuid.uuid4().hex[:14]}"
        )
        eff_title = str(
            redact_sensitive_data(str(title or "").strip(), preserve_env_var_refs=True)
        )[:256]
        if not eff_title:
            existing_chats = self.list_queue_item_chats(clean_key, profile_name=clean_prof)
            eff_title = "Main Triage Chat" if len(existing_chats) == 0 else f"Chat #{len(existing_chats) + 1}"
        eff_actor = (
            str(redact_sensitive_data(str(created_by or self._config.analyst_id or "").strip()))[:128]
        )
        now_iso = _now_iso()
        row = {
            "chat_id": clean_cid,
            "event_key": clean_key,
            "title": eff_title,
            "created_by": eff_actor,
            "persona_id": str(persona_id or "").strip()[:128],
            "created_at": now_iso,
            "updated_at": now_iso,
        }

        def _tx(sess: Session) -> None:
            existing = sess.execute(
                select(queue_item_chats_table.c.chat_id).where(
                    and_(
                        queue_item_chats_table.c.profile_name == clean_prof,
                        queue_item_chats_table.c.event_key == clean_key,
                        queue_item_chats_table.c.chat_id == clean_cid,
                    )
                )
            ).first()
            if existing is None:
                sess.execute(
                    insert(queue_item_chats_table).values(profile_name=clean_prof, **row)
                )
            else:
                sess.execute(
                    update(queue_item_chats_table)
                    .where(
                        and_(
                            queue_item_chats_table.c.profile_name == clean_prof,
                            queue_item_chats_table.c.event_key == clean_key,
                            queue_item_chats_table.c.chat_id == clean_cid,
                        )
                    )
                    .values(title=eff_title, updated_at=now_iso)
                )

        self._run_write_tx(_tx)
        return {**row, "panel_count": 0}

    def rename_queue_item_chat(
        self,
        chat_id: str,
        *,
        title: str | None = None,
        persona_id: str | None = None,
        event_key: str | None = None,
        profile_name: str | None = None,
    ) -> dict[str, Any] | None:
        """Rename or update persona on a unified queue item chat and sync child panel metadata."""
        clean_cid = str(chat_id or "").strip()
        clean_ev = str(event_key or "").strip() if event_key is not None else ""
        clean_title = (
            str(redact_sensitive_data(str(title or "").strip(), preserve_env_var_refs=True))[:256]
            if title is not None
            else ""
        )
        clean_persona = str(persona_id).strip()[:128] if persona_id is not None else None
        if not clean_cid or (not clean_title and clean_persona is None):
            return None
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        now_iso = _now_iso()

        def _tx(sess: Session) -> dict[str, Any] | None:
            lookup_stmt = select(queue_item_chats_table).where(
                and_(
                    queue_item_chats_table.c.profile_name == clean_prof,
                    queue_item_chats_table.c.chat_id == clean_cid,
                )
            )
            if clean_ev:
                lookup_stmt = lookup_stmt.where(
                    queue_item_chats_table.c.event_key == clean_ev
                )
            existing = sess.execute(lookup_stmt).mappings().first()
            if existing is None:
                return None
            target_ev = str(existing["event_key"])
            chat_match = and_(
                queue_item_chats_table.c.profile_name == clean_prof,
                queue_item_chats_table.c.event_key == target_ev,
                queue_item_chats_table.c.chat_id == clean_cid,
            )
            panel_match = (
                and_(
                    event_ai_panels_table.c.profile_name == clean_prof,
                    event_ai_panels_table.c.event_key == target_ev,
                    or_(
                        event_ai_panels_table.c.chat_id == "",
                        event_ai_panels_table.c.chat_id == "default",
                    ),
                )
                if clean_cid == "default"
                else and_(
                    event_ai_panels_table.c.profile_name == clean_prof,
                    event_ai_panels_table.c.event_key == target_ev,
                    event_ai_panels_table.c.chat_id == clean_cid,
                )
            )
            chat_updates: dict[str, Any] = {"updated_at": now_iso}
            if clean_title:
                chat_updates["title"] = clean_title
            if clean_persona is not None:
                chat_updates["persona_id"] = clean_persona
            sess.execute(
                update(queue_item_chats_table)
                .where(chat_match)
                .values(**chat_updates)
            )
            if clean_title:
                sess.execute(
                    update(event_ai_panels_table)
                    .where(panel_match)
                    .values(chat_title=clean_title)
                )
            updated = sess.execute(
                select(queue_item_chats_table).where(chat_match)
            ).mappings().one()
            cnt = sess.execute(
                select(func.count(event_ai_panels_table.c.entry_id)).where(panel_match)
            ).scalar()
            return {
                "chat_id": str(updated["chat_id"]),
                "event_key": str(updated["event_key"]),
                "title": str(updated["title"]),
                "created_by": str(updated["created_by"] or ""),
                "persona_id": str(updated.get("persona_id") or ""),
                "created_at": str(updated["created_at"] or ""),
                "updated_at": str(updated["updated_at"] or ""),
                "panel_count": int(cnt or 0),
            }

        return self._run_write_tx(_tx)

    def delete_queue_item_chat(
        self,
        chat_id: str,
        *,
        event_key: str | None = None,
        profile_name: str | None = None,
    ) -> bool:
        """Delete a unified queue item chat and its attached panels."""
        clean_cid = str(chat_id or "").strip()
        clean_ev = str(event_key or "").strip() if event_key is not None else ""
        if not clean_cid:
            return False
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)

        def _tx(sess: Session) -> bool:
            if clean_cid == "default" and clean_ev:
                res_p = cast(
                    CursorResult[Any],
                    sess.execute(
                        delete(event_ai_panels_table).where(
                            and_(
                                event_ai_panels_table.c.profile_name == clean_prof,
                                event_ai_panels_table.c.event_key == clean_ev,
                                or_(
                                    event_ai_panels_table.c.chat_id == "",
                                    event_ai_panels_table.c.chat_id == "default",
                                ),
                            )
                        )
                    ),
                )
                res_c = cast(
                    CursorResult[Any],
                    sess.execute(
                        delete(queue_item_chats_table).where(
                            and_(
                                queue_item_chats_table.c.profile_name == clean_prof,
                                queue_item_chats_table.c.event_key == clean_ev,
                                queue_item_chats_table.c.chat_id == "default",
                            )
                        )
                    ),
                )
                return bool((res_p.rowcount or 0) > 0 or (res_c.rowcount or 0) > 0)

            p_stmt = delete(event_ai_panels_table).where(
                and_(
                    event_ai_panels_table.c.profile_name == clean_prof,
                    event_ai_panels_table.c.chat_id == clean_cid,
                )
            )
            c_stmt = delete(queue_item_chats_table).where(
                and_(
                    queue_item_chats_table.c.profile_name == clean_prof,
                    queue_item_chats_table.c.chat_id == clean_cid,
                )
            )
            if clean_ev:
                p_stmt = p_stmt.where(event_ai_panels_table.c.event_key == clean_ev)
                c_stmt = c_stmt.where(queue_item_chats_table.c.event_key == clean_ev)
            res_p = cast(CursorResult[Any], sess.execute(p_stmt))
            res_c = cast(CursorResult[Any], sess.execute(c_stmt))
            return bool((res_p.rowcount or 0) > 0 or (res_c.rowcount or 0) > 0)

        return self._run_write_tx(_tx)

    def has_investigation(
        self,
        event_key: str,
        *,
        profile_name: str | None = None,
    ) -> bool:
        clean_key = str(event_key or "").strip()
        if not clean_key:
            return False
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        with self.session() as sess:
            row = sess.execute(
                select(event_ai_panels_table.c.entry_id)
                .where(
                    and_(
                        event_ai_panels_table.c.profile_name == clean_prof,
                        event_ai_panels_table.c.event_key == clean_key,
                    )
                )
                .limit(1)
            ).first()
        return row is not None

    def query_investigated_keys(self, *, profile_name: str | None = None) -> list[str]:
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)
        with self.session() as sess:
            rows = sess.execute(
                select(event_ai_panels_table.c.event_key)
                .where(event_ai_panels_table.c.profile_name == clean_prof)
                .distinct()
            ).all()
        return [str(r[0]) for r in rows if r[0]]

    def get_unique_event(self, event_key: str) -> dict[str, Any] | None:
        clean_key = str(event_key or "").strip()
        if not clean_key:
            return None
        self._ensure_ready()
        with self.session() as sess:
            row = sess.execute(
                select(unique_events_table).where(unique_events_table.c.event_key == clean_key)
            ).mappings().first()
        if row is None:
            return None
        return self._row_to_unique_event_dict(row)

    @staticmethod
    def _row_to_unique_event_dict(row: Mapping[Any, Any]) -> dict[str, Any]:
        try:
            meta = json.loads(row.get("metadata_json") or "{}")
        except ValueError:
            meta = {}
        return {
            "event_key": row["event_key"],
            "source_kind": row["source_kind"],
            "native_id": row["native_id"],
            "scope": row["scope"],
            "title": row["title"],
            "severity": row["severity"],
            "status": row["status"],
            "timestamp": row["event_timestamp"],
            "summary": row["summary"],
            "metadata": meta if isinstance(meta, dict) else {},
        }

    def list_unique_events(
        self,
        *,
        investigated_only: bool = False,
        profile_name: str | None = None,
    ) -> list[dict[str, Any]]:
        self._ensure_ready()
        with self.session() as sess:
            if not investigated_only:
                rows = sess.execute(
                    select(unique_events_table).order_by(unique_events_table.c.updated_at.asc())
                ).mappings().all()
            else:
                investigated = set(self.query_investigated_keys(profile_name=profile_name))
                if not investigated:
                    return []
                rows = sess.execute(
                    select(unique_events_table)
                    .where(unique_events_table.c.event_key.in_(investigated))
                    .order_by(unique_events_table.c.updated_at.asc())
                ).mappings().all()
        return [self._row_to_unique_event_dict(r) for r in rows]

    def unmark_unique_event(self, event_key: str) -> bool:
        clean_key = str(event_key or "").strip()
        if not clean_key:
            return False
        self._ensure_ready()
        def _tx(sess: Session) -> bool:
            has_panels = sess.execute(
                select(event_ai_panels_table.c.entry_id)
                .where(event_ai_panels_table.c.event_key == clean_key)
                .limit(1)
            ).first()
            if has_panels is not None:
                return False
            res = cast(
                CursorResult[Any],
                sess.execute(
                    delete(unique_events_table).where(unique_events_table.c.event_key == clean_key)
                ),
            )
            return bool(res.rowcount and res.rowcount > 0)

        return self._run_write_tx(_tx)

    def clear_events_and_panels(
        self,
        event_key: str | None = None,
        *,
        profile_name: str | None = None,
    ) -> None:
        self._ensure_ready()
        clean_prof = self._effective_profile(profile_name)

        def _tx(sess: Session) -> None:
            if event_key is None:
                sess.execute(
                    delete(event_ai_panels_table).where(
                        event_ai_panels_table.c.profile_name == clean_prof
                    )
                )
                sess.execute(
                    delete(queue_item_chats_table).where(
                        queue_item_chats_table.c.profile_name == clean_prof
                    )
                )
                remaining_keys = select(event_ai_panels_table.c.event_key).distinct()
                sess.execute(
                    delete(unique_events_table).where(
                        ~unique_events_table.c.event_key.in_(remaining_keys)
                    )
                )
            else:
                clean_key = str(event_key).strip()
                sess.execute(
                    delete(event_ai_panels_table).where(
                        and_(
                            event_ai_panels_table.c.profile_name == clean_prof,
                            event_ai_panels_table.c.event_key == clean_key,
                        )
                    )
                )
                sess.execute(
                    delete(queue_item_chats_table).where(
                        and_(
                            queue_item_chats_table.c.profile_name == clean_prof,
                            queue_item_chats_table.c.event_key == clean_key,
                        )
                    )
                )
                other_panel = sess.execute(
                    select(event_ai_panels_table.c.entry_id)
                    .where(event_ai_panels_table.c.event_key == clean_key)
                    .limit(1)
                ).first()
                if other_panel is None:
                    sess.execute(
                        delete(unique_events_table).where(
                            unique_events_table.c.event_key == clean_key
                        )
                    )

        self._run_write_tx(_tx)

    # ------------------------------------------------------------------
    # Audit Log Persistence (Tagged with analyst_id & workstation_id)
    # ------------------------------------------------------------------

    def _prepare_audit_row(self, entry: AuditEntry) -> tuple[AuditEntry, dict[str, Any]]:
        entry_id = entry.entry_id.strip() if isinstance(entry.entry_id, str) else ""
        if not entry_id:
            entry_id = uuid.uuid4().hex[:16]

        timestamp = entry.timestamp.strip() if isinstance(entry.timestamp, str) else ""
        if not timestamp:
            timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        created_at = _parse_timestamp_epoch(timestamp, fallback=time.time())

        raw_payload = dict(entry.payload) if isinstance(entry.payload, Mapping) else {}
        redacted_payload_obj = redact_sensitive_data(raw_payload)
        redacted_payload: dict[str, Any] = (
            dict(redacted_payload_obj) if isinstance(redacted_payload_obj, Mapping) else {}
        )

        analyst_id = (
            getattr(entry, "analyst_id", "") or ""
        ).strip() or self._config.analyst_id
        workstation_id = (
            getattr(entry, "workstation_id", "") or ""
        ).strip() or self._config.workstation_id

        sanitized = AuditEntry(
            entry_id=entry_id,
            timestamp=timestamp,
            run_id=str(entry.run_id or ""),
            event_key=str(redact_sensitive_data(entry.event_key or "")),
            provider=str(redact_sensitive_data(entry.provider or "")),
            mode=str(entry.mode or ""),
            event_type=entry.event_type,
            tool_name=str(redact_sensitive_data(entry.tool_name or "")),
            allowed=entry.allowed,
            reason=str(redact_sensitive_data(entry.reason or "")),
            payload=redacted_payload,
            analyst_id=str(redact_sensitive_data(analyst_id)),
            workstation_id=str(redact_sensitive_data(workstation_id)),
        )
        row = {
            "entry_id": sanitized.entry_id,
            "profile_name": self._effective_profile(),
            "timestamp": sanitized.timestamp,
            "created_at": created_at,
            "run_id": sanitized.run_id[:128],
            "event_key": sanitized.event_key[:512],
            "provider": sanitized.provider[:64],
            "mode": sanitized.mode[:64],
            "event_type": sanitized.event_type[:64],
            "tool_name": sanitized.tool_name[:128],
            "allowed": sanitized.allowed,
            "reason": sanitized.reason,
            "payload_json": _json_dumps_safe(sanitized.payload),
            "ocsf_json": _json_dumps_safe(sanitized.to_ocsf()),
            "analyst_id": sanitized.analyst_id[:128],
            "workstation_id": sanitized.workstation_id[:128],
        }
        return sanitized, row

    def _insert_audit_rows(self, sess: Session, rows: Sequence[dict[str, Any]]) -> None:
        if not rows:
            return
        deduped = list({str(r["entry_id"]): r for r in rows}.values())
        ins_factory = _dialect_insert(self._dialect, audit_logs_table)
        if ins_factory is not None:
            chunk_sz = _upsert_chunk_size(16)
            for start in range(0, len(deduped), chunk_sz):
                chunk = deduped[start : start + chunk_sz]
                sess.execute(
                    ins_factory.values(chunk).on_conflict_do_nothing(
                        index_elements=["entry_id"]
                    )
                )
            return
        for row_vals in deduped:
            existing = sess.execute(
                select(audit_logs_table.c.entry_id).where(
                    audit_logs_table.c.entry_id == row_vals["entry_id"]
                )
            ).first()
            if existing is None:
                sess.execute(insert(audit_logs_table).values(**row_vals))

    def append_audit_entry(self, entry: AuditEntry) -> AuditEntry:
        """Redact sensitive values, tag analyst/workstation, and insert idempotently."""
        self._ensure_ready()
        sanitized, row = self._prepare_audit_row(entry)

        def _tx(sess: Session) -> None:
            self._insert_audit_rows(sess, [row])

        self._run_write_tx(_tx)
        return sanitized

    def append_audit_entries(self, entries: Sequence[AuditEntry]) -> list[AuditEntry]:
        """Redact and insert a batch of audit entries in a single transaction."""
        if not entries:
            return []
        self._ensure_ready()
        prepared = [self._prepare_audit_row(e) for e in entries]
        sanitized_list = [s for s, _ in prepared]
        rows = [r for _, r in prepared]

        def _tx(sess: Session) -> None:
            self._insert_audit_rows(sess, rows)

        self._run_write_tx(_tx)
        return sanitized_list

    def count_audit_entries(
        self,
        *,
        limit: int = 500,
        profile_name: str | None = None,
    ) -> int:
        """Return bounded count of audit rows without loading large JSON columns."""
        if limit <= 0:
            return 0
        self._ensure_ready()
        stmt = select(audit_logs_table.c.entry_id)
        if profile_name != "*":
            stmt = stmt.where(
                audit_logs_table.c.profile_name == self._effective_profile(profile_name)
            )
        subq = stmt.limit(int(limit)).subquery()
        with self.session() as sess:
            cnt = sess.execute(select(func.count()).select_from(subq)).scalar_one()
        return int(cnt or 0)

    def query_audit_entries(
        self,
        *,
        event_key: str | None = None,
        run_id: str | None = None,
        event_type: str | None = None,
        event_types: Sequence[str] | set[str] | frozenset[str] | None = None,
        exclude_event_types: Sequence[str] | set[str] | frozenset[str] | None = None,
        blocked_only: bool = False,
        limit: int = 500,
        profile_name: str | None = None,
    ) -> list[AuditEntry]:
        """Query persisted audit log entries with optional filters."""
        if limit <= 0:
            return []
        self._ensure_ready()

        stmt = select(audit_logs_table)
        if profile_name != "*":
            stmt = stmt.where(
                audit_logs_table.c.profile_name == self._effective_profile(profile_name)
            )
        if event_key is not None:
            stmt = stmt.where(audit_logs_table.c.event_key == event_key)
        if run_id is not None:
            stmt = stmt.where(audit_logs_table.c.run_id == run_id)
        if event_type is not None:
            stmt = stmt.where(audit_logs_table.c.event_type == event_type)
        if event_types is not None:
            inc = list(event_types)
            if not inc:
                return []
            stmt = stmt.where(audit_logs_table.c.event_type.in_(inc))
        if exclude_event_types is not None:
            exc = list(exclude_event_types)
            if exc:
                stmt = stmt.where(~audit_logs_table.c.event_type.in_(exc))
        if blocked_only:
            stmt = stmt.where(
                or_(
                    audit_logs_table.c.event_type == "blocked_action",
                    audit_logs_table.c.allowed.is_(False),
                )
            )
        stmt = stmt.order_by(
            audit_logs_table.c.created_at.desc(),
            audit_logs_table.c.entry_id.desc(),
        ).limit(int(limit))

        with self.session() as sess:
            rows = list(sess.execute(stmt).mappings().all())

        rows.reverse()
        entries: list[AuditEntry] = []
        for row in rows:
            ev_type_raw = str(row.get("event_type") or "")
            if ev_type_raw not in VALID_AUDIT_EVENT_TYPES:
                continue
            try:
                payload = json.loads(row.get("payload_json") or "{}")
            except ValueError:
                payload = {}
            entry = AuditEntry.from_dict(
                {
                    "entry_id": row["entry_id"],
                    "timestamp": row["timestamp"],
                    "run_id": row["run_id"],
                    "event_key": row["event_key"],
                    "provider": row["provider"],
                    "mode": row["mode"],
                    "event_type": ev_type_raw,
                    "tool_name": row["tool_name"],
                    "allowed": row["allowed"],
                    "reason": row["reason"],
                    "payload": payload if isinstance(payload, dict) else {},
                    "analyst_id": row.get("analyst_id") or "",
                    "workstation_id": row.get("workstation_id") or "",
                }
            )
            if entry is not None:
                entries.append(entry)
        return entries

    # ------------------------------------------------------------------
    # Workstation + Profile Scoped AI Policy & Workspace Layouts
    # ------------------------------------------------------------------

    ADMIN_POLICY_WORKSTATION_ID = "__admin__"

    def load_ai_policy(
        self,
        *,
        workstation_id: str | None = None,
        profile_name: str | None = None,
    ) -> dict[str, Any] | None:
        """Load AI policy dict, preferring the Admin DB source of record."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        ws = (workstation_id or self._config.workstation_id).strip() or "default-workstation"
        with self.session() as sess:
            row = None
            if workstation_id is None:
                row = sess.execute(
                    select(ai_policies_table.c.policy_json).where(
                        and_(
                            ai_policies_table.c.workstation_id == self.ADMIN_POLICY_WORKSTATION_ID,
                            ai_policies_table.c.profile_name == prof,
                        )
                    )
                ).first()
            if row is None or not row[0]:
                row = sess.execute(
                    select(ai_policies_table.c.policy_json).where(
                        and_(
                            ai_policies_table.c.workstation_id == ws,
                            ai_policies_table.c.profile_name == prof,
                        )
                    )
                ).first()
        if row is None or not row[0]:
            return None
        try:
            loaded = json.loads(row[0])
            return dict(loaded) if isinstance(loaded, Mapping) else None
        except ValueError:
            return None

    def load_ai_policy_meta(
        self,
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Return metadata about the DB-stored AI policy source of record."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        with self.session() as sess:
            admin_row = sess.execute(
                select(ai_policies_table.c.updated_at).where(
                    and_(
                        ai_policies_table.c.workstation_id == self.ADMIN_POLICY_WORKSTATION_ID,
                        ai_policies_table.c.profile_name == prof,
                    )
                )
            ).first()
            if admin_row is not None:
                return {
                    "exists": True,
                    "scope": "admin_global",
                    "source_of_record": "database",
                    "profile_name": prof,
                    "updated_at": float(admin_row[0] or 0.0),
                }
            ws = self._config.workstation_id.strip() or "default-workstation"
            ws_row = sess.execute(
                select(ai_policies_table.c.updated_at).where(
                    and_(
                        ai_policies_table.c.workstation_id == ws,
                        ai_policies_table.c.profile_name == prof,
                    )
                )
            ).first()
            if ws_row is not None:
                return {
                    "exists": True,
                    "scope": "workstation",
                    "source_of_record": "database",
                    "profile_name": prof,
                    "updated_at": float(ws_row[0] or 0.0),
                }
        return {
            "exists": False,
            "scope": "default",
            "source_of_record": "default",
            "profile_name": prof,
            "updated_at": 0.0,
        }

    def save_ai_policy(
        self,
        policy_dict: Mapping[str, Any],
        *,
        workstation_id: str | None = None,
        profile_name: str | None = None,
    ) -> None:
        """Persist AI policy dict scoped to ``(workstation_id, profile_name)``."""
        self._ensure_ready()
        ws = (workstation_id or self._config.workstation_id).strip() or "default-workstation"
        prof = (profile_name or self._config.profile_name).strip() or "default"
        redacted_raw = redact_sensitive_data(dict(policy_dict))
        clean = dict(redacted_raw) if isinstance(redacted_raw, Mapping) else {}
        policy_json = _json_dumps_safe(clean)
        now = time.time()

        def _tx(sess: Session) -> None:
            existing = sess.execute(
                select(ai_policies_table.c.id).where(
                    and_(
                        ai_policies_table.c.workstation_id == ws,
                        ai_policies_table.c.profile_name == prof,
                    )
                )
            ).first()
            if existing is None:
                sess.execute(
                    insert(ai_policies_table).values(
                        workstation_id=ws,
                        profile_name=prof,
                        policy_json=policy_json,
                        updated_at=now,
                    )
                )
            else:
                sess.execute(
                    update(ai_policies_table)
                    .where(ai_policies_table.c.id == existing[0])
                    .values(policy_json=policy_json, updated_at=now)
                )

        self._run_write_tx(_tx)

    def save_admin_ai_policy(
        self,
        policy_dict: Mapping[str, Any],
        *,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Persist AI policy as the profile-wide Admin DB source of record."""
        self.save_ai_policy(
            policy_dict,
            workstation_id=self.ADMIN_POLICY_WORKSTATION_ID,
            profile_name=profile_name,
        )
        return self.load_ai_policy_meta(profile_name=profile_name)

    def save_workspace_layout(
        self,
        *,
        mode: str = "tabbed",
        state: Mapping[str, Any] | None = None,
        workstation_id: str | None = None,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Persist TUI/Web BSP workspace mode & layout scoped to ``(workstation_id, profile_name)``."""
        self._ensure_ready()
        ws = (workstation_id or self._config.workstation_id).strip() or "default-workstation"
        prof = (profile_name or self._config.profile_name).strip() or "default"
        clean_mode = "tiling" if str(mode or "").strip().lower() == "tiling" else "tabbed"
        redacted_state_raw = redact_sensitive_data(dict(state) if state else {})
        clean_state: dict[str, Any] = (
            dict(redacted_state_raw) if isinstance(redacted_state_raw, Mapping) else {}
        )
        state_json = _json_dumps_safe(clean_state)
        now = time.time()

        def _tx(sess: Session) -> None:
            existing = sess.execute(
                select(workspace_layouts_table.c.id).where(
                    and_(
                        workspace_layouts_table.c.workstation_id == ws,
                        workspace_layouts_table.c.profile_name == prof,
                    )
                )
            ).first()
            if existing is None:
                sess.execute(
                    insert(workspace_layouts_table).values(
                        workstation_id=ws,
                        profile_name=prof,
                        mode=clean_mode,
                        state_json=state_json,
                        updated_at=now,
                    )
                )
            else:
                sess.execute(
                    update(workspace_layouts_table)
                    .where(workspace_layouts_table.c.id == existing[0])
                    .values(mode=clean_mode, state_json=state_json, updated_at=now)
                )

        self._run_write_tx(_tx)
        return {
            "mode": clean_mode,
            "state": clean_state,
            "workstation_id": ws,
            "profile_name": prof,
            "updated_at": now,
        }

    def load_workspace_layout(
        self,
        *,
        workstation_id: str | None = None,
        profile_name: str | None = None,
    ) -> dict[str, Any]:
        """Load workspace mode & layout scoped to ``(workstation_id, profile_name)``."""
        self._ensure_ready()
        ws = (workstation_id or self._config.workstation_id).strip() or "default-workstation"
        prof = (profile_name or self._config.profile_name).strip() or "default"
        with self.session() as sess:
            row = sess.execute(
                select(workspace_layouts_table).where(
                    and_(
                        workspace_layouts_table.c.workstation_id == ws,
                        workspace_layouts_table.c.profile_name == prof,
                    )
                )
            ).mappings().first()
        if row is None:
            return {
                "mode": "tabbed",
                "state": {},
                "workstation_id": ws,
                "profile_name": prof,
                "updated_at": 0.0,
            }
        try:
            state = json.loads(row["state_json"] or "{}")
        except ValueError:
            state = {}
        return {
            "mode": "tiling" if str(row["mode"]).strip().lower() == "tiling" else "tabbed",
            "state": state if isinstance(state, dict) else {},
            "workstation_id": ws,
            "profile_name": prof,
            "updated_at": float(row["updated_at"]),
        }

    # ------------------------------------------------------------------
    # Interface Branding (DB-backed, shared per profile)
    # ------------------------------------------------------------------

    @staticmethod
    def _decode_ui_branding_row(prof: str, row: Any) -> dict[str, Any]:
        if row is None or not row[0]:
            out = normalize_ui_branding(None)
            out.update(
                {
                    "profile_name": prof,
                    "customized": False,
                    "updated_by": "",
                    "updated_at": 0.0,
                }
            )
            return out
        try:
            loaded = json.loads(row[0])
        except ValueError:
            loaded = {}
        out = normalize_ui_branding(loaded if isinstance(loaded, Mapping) else {})
        out.update(
            {
                "profile_name": prof,
                "customized": True,
                "updated_by": str(row[1] or ""),
                "updated_at": float(row[2] or 0.0),
            }
        )
        return out

    def get_ui_branding(self, *, profile_name: str | None = None) -> dict[str, Any]:
        """Load interface branding configuration for ``profile_name`` from the DB."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        with self.session() as sess:
            row = sess.execute(
                select(
                    ui_branding_table.c.branding_json,
                    ui_branding_table.c.updated_by,
                    ui_branding_table.c.updated_at,
                ).where(ui_branding_table.c.profile_name == prof)
            ).first()
        return self._decode_ui_branding_row(prof, row)

    def save_ui_branding(
        self,
        branding_dict: Mapping[str, Any],
        *,
        profile_name: str | None = None,
        updated_by: str = "",
    ) -> dict[str, Any]:
        """Validate and persist interface branding configuration in the DB."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"
        clean = validate_ui_branding_input(branding_dict)
        branding_json = _json_dumps_safe(clean)
        actor = str(updated_by or "").strip()[:128]
        now = time.time()

        def _tx(sess: Session) -> None:
            existing = sess.execute(
                select(ui_branding_table.c.id).where(
                    ui_branding_table.c.profile_name == prof
                )
            ).first()
            if existing is None:
                sess.execute(
                    insert(ui_branding_table).values(
                        profile_name=prof,
                        branding_json=branding_json,
                        updated_by=actor,
                        updated_at=now,
                    )
                )
            else:
                sess.execute(
                    update(ui_branding_table)
                    .where(ui_branding_table.c.id == existing[0])
                    .values(
                        branding_json=branding_json,
                        updated_by=actor,
                        updated_at=now,
                    )
                )

        self._run_write_tx(_tx)
        out = dict(clean)
        out.update(
            {
                "profile_name": prof,
                "customized": True,
                "updated_by": actor,
                "updated_at": now,
            }
        )
        return out

    def reset_ui_branding(self, *, profile_name: str | None = None) -> dict[str, Any]:
        """Reset interface branding for ``profile_name`` back to defaults."""
        self._ensure_ready()
        prof = (profile_name or self._config.profile_name).strip() or "default"

        def _tx(sess: Session) -> None:
            sess.execute(
                delete(ui_branding_table).where(ui_branding_table.c.profile_name == prof)
            )

        self._run_write_tx(_tx)
        out = normalize_ui_branding(None)
        out.update(
            {
                "profile_name": prof,
                "customized": False,
                "updated_by": "",
                "updated_at": 0.0,
            }
        )
        return out

