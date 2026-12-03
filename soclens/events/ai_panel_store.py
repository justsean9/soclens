"""Per-event AI investigation panel persistence (JSONL/JSON + SQLite/Postgres storage)."""

from __future__ import annotations

import hashlib
import inspect
import json
import logging
import os
import tempfile
import threading
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from soclens.agent.audit import redact_sensitive_data
from soclens.agent.policy import VALID_INVESTIGATION_MODES, InvestigationMode
from soclens.core_config.config import get_workspace_dir
from soclens.events.normalizers import (
    UniqueEvent,
    _first_str,
    _normalize_scope,
    _redact_text,
    _sanitize_metadata,
    _utc_now_iso,
)

if TYPE_CHECKING:
    from soclens.agent.orchestrator import InvestigationResult
    from soclens.storage_repos import StorageManager

logger = logging.getLogger("soclens.events")

def _sanitize_thinking_steps(raw: Any) -> list[str]:
    """Normalize and redact persisted ``thinking_steps`` lists."""
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, Mapping)):
        return []
    out: list[str] = []
    for item in raw:
        if item is None:
            continue
        cleaned = _redact_text(str(item)).strip()
        if cleaned:
            out.append(cleaned)
    return out


@dataclass(frozen=True)
class EventAIPanelEntry:
    """One persisted AI response / investigation panel attached to a ``UniqueEvent``."""

    entry_id: str
    run_id: str
    timestamp: str
    mode: InvestigationMode
    provider: str
    model: str
    question: str
    answer_markdown: str
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    blocked_actions: list[dict[str, Any]] = field(default_factory=list)
    status: str = "completed"
    auto_triggered: bool = False
    error: str = ""
    chat_id: str = ""
    chat_title: str = ""
    analyst_id: str = ""
    persona_id: str = ""
    thinking_steps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize entry into a redacted JSON-friendly dictionary."""
        sanitized_tools = _sanitize_list_of_mappings(self.tool_calls)
        sanitized_blocked = _sanitize_list_of_mappings(self.blocked_actions)
        sanitized_thinking = _sanitize_thinking_steps(self.thinking_steps)
        return {
            "entry_id": self.entry_id,
            "run_id": self.run_id,
            "timestamp": self.timestamp,
            "mode": self.mode,
            "provider": _redact_text(self.provider),
            "model": _redact_text(self.model),
            "question": _redact_text(self.question),
            "answer_markdown": _redact_text(self.answer_markdown),
            "tool_calls": sanitized_tools,
            "blocked_actions": sanitized_blocked,
            "thinking_steps": sanitized_thinking,
            "status": self.status,
            "auto_triggered": bool(self.auto_triggered),
            "error": _redact_text(self.error),
            "chat_id": self.chat_id,
            "chat_title": _redact_text(self.chat_title),
            "analyst_id": _redact_text(self.analyst_id),
            "persona_id": str(self.persona_id or ""),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> EventAIPanelEntry | None:
        """Reconstruct an ``EventAIPanelEntry`` from JSON, returning ``None`` if invalid."""
        if not isinstance(raw, Mapping):
            return None

        mode_raw = raw.get("mode")
        if not isinstance(mode_raw, str) or mode_raw not in VALID_INVESTIGATION_MODES:
            return None
        mode = cast(InvestigationMode, mode_raw)

        run_id = _first_str(raw.get("run_id"), ignore_dash=False)
        if not run_id:
            return None

        entry_id = _first_str(raw.get("entry_id"), ignore_dash=False) or uuid.uuid4().hex[:16]
        timestamp = _first_str(raw.get("timestamp"), ignore_dash=False) or _utc_now_iso()

        tool_calls_raw = raw.get("tool_calls")
        tool_calls = _sanitize_list_of_mappings(
            tool_calls_raw if isinstance(tool_calls_raw, list) else []
        )

        blocked_raw = raw.get("blocked_actions")
        blocked_actions = _sanitize_list_of_mappings(
            blocked_raw if isinstance(blocked_raw, list) else []
        )
        thinking_steps = _sanitize_thinking_steps(raw.get("thinking_steps"))

        return cls(
            entry_id=entry_id,
            run_id=run_id,
            timestamp=timestamp,
            mode=mode,
            provider=_redact_text(_first_str(raw.get("provider"), ignore_dash=False)),
            model=_redact_text(_first_str(raw.get("model"), ignore_dash=False)),
            question=_redact_text(str(raw.get("question") or "")),
            answer_markdown=_redact_text(str(raw.get("answer_markdown") or "")),
            tool_calls=tool_calls,
            blocked_actions=blocked_actions,
            status=_first_str(raw.get("status"), ignore_dash=False) or "completed",
            auto_triggered=bool(raw.get("auto_triggered", False)),
            error=_redact_text(str(raw.get("error") or "")),
            chat_id=_first_str(raw.get("chat_id"), ignore_dash=False),
            chat_title=_redact_text(_first_str(raw.get("chat_title"), ignore_dash=False)),
            analyst_id=_redact_text(_first_str(raw.get("analyst_id"), ignore_dash=False)),
            persona_id=_first_str(raw.get("persona_id"), ignore_dash=False),
            thinking_steps=thinking_steps,
        )


def _sanitize_list_of_mappings(items: Sequence[Any]) -> list[dict[str, Any]]:
    sanitized: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        redacted = redact_sensitive_data(dict(item))
        if isinstance(redacted, Mapping):
            sanitized.append(dict(redacted))
    return sanitized


_STORE_LOCKS_GUARD = threading.Lock()
_STORE_LOCKS: dict[Path, threading.RLock] = {}


def _resolve_store_path(path: Path) -> Path:
    expanded = path.expanduser()
    try:
        return expanded.resolve()
    except OSError:
        try:
            return Path(os.path.abspath(os.fspath(expanded)))
        except OSError:
            return expanded.absolute()


def _get_store_lock(path: Path) -> threading.RLock:
    resolved = _resolve_store_path(path)
    with _STORE_LOCKS_GUARD:
        lock = _STORE_LOCKS.get(resolved)
        if lock is None:
            lock = threading.RLock()
            _STORE_LOCKS[resolved] = lock
        return lock


def _atomic_write_text(path: Path, text: str, *, prefix: str) -> None:
    target = _resolve_store_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=prefix,
        suffix=".tmp",
        dir=str(target.parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
            fh.flush()
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class EventAIStore:
    """Thread-safe, atomically persisted store for unique events and attached AI panels."""

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        storage: StorageManager | None = None,
    ) -> None:
        self._has_explicit_path = path is not None
        if path is not None:
            self._path = _resolve_store_path(Path(path))
        else:
            self._path = _resolve_store_path(
                get_workspace_dir() / ".soclens_cache" / "event_ai_panels.json"
            )
        self._storage: StorageManager | None = storage
        self._lock = _get_store_lock(self._path)
        self._events: dict[str, UniqueEvent] = {}
        self._panels: dict[str, list[EventAIPanelEntry]] = {}
        self._last_digest: bytes | None = None
        if self._storage is None or self._has_explicit_path:
            with self._lock:
                self._reload_if_needed_locked(force=True)

    @property
    def path(self) -> Path:
        return self._path

    @property
    def storage(self) -> StorageManager | None:
        return self._storage

    def rebind_storage(self, storage: StorageManager | None) -> None:
        """Thread-safely rebind the backing ``StorageManager``."""
        with self._lock:
            self._storage = storage

    def rebind_path(self, path: Path | str) -> None:
        """Thread-safely rebind this event store to a new JSON file path and reload."""
        new_path = _resolve_store_path(Path(path))
        new_lock = _get_store_lock(new_path)
        old_lock = self._lock
        if old_lock is new_lock:
            with old_lock:
                self._path = new_path
                self._has_explicit_path = True
                self._last_digest = None
                self._reload_if_needed_locked(force=True)
            return
        first_lock, second_lock = (
            (old_lock, new_lock) if id(old_lock) < id(new_lock) else (new_lock, old_lock)
        )
        with first_lock:
            with second_lock:
                self._path = new_path
                self._has_explicit_path = True
                self._lock = new_lock
                self._events = {}
                self._panels = {}
                self._last_digest = None
                self._reload_if_needed_locked(force=True)

    def _reload_if_needed_locked(self, *, force: bool = False) -> None:
        try:
            raw_bytes = self._path.read_bytes()
        except OSError:
            self._events = {}
            self._panels = {}
            self._last_digest = None
            return

        digest = hashlib.sha256(raw_bytes).digest()
        if not force and self._last_digest == digest:
            return

        try:
            raw_text = raw_bytes.decode("utf-8")
            if not raw_text.strip():
                self._events = {}
                self._panels = {}
                self._last_digest = digest
                return
            payload = json.loads(raw_text)
        except ValueError as exc:
            logger.warning(
                "Failed to load event AI panels from %s (%s); recovering with empty store.",
                self._path,
                exc,
            )
            self._events = {}
            self._panels = {}
            self._last_digest = digest
            return

        if not isinstance(payload, Mapping):
            logger.warning(
                "Event AI panels file %s contained non-mapping payload (%s); resetting.",
                self._path,
                type(payload).__name__,
            )
            self._events = {}
            self._panels = {}
            self._last_digest = digest
            return

        events_raw = payload.get("events")
        new_events: dict[str, UniqueEvent] = {}
        new_panels: dict[str, list[EventAIPanelEntry]] = {}
        if isinstance(events_raw, Mapping):
            for rec in events_raw.values():
                if not isinstance(rec, Mapping):
                    continue
                ev_candidate = rec.get("event")
                ev_raw: Mapping[str, Any] = (
                    ev_candidate if isinstance(ev_candidate, Mapping) else rec
                )
                ev = UniqueEvent.from_dict(ev_raw)
                if ev is None:
                    continue
                panels_raw = rec.get("panels")
                panels: list[EventAIPanelEntry] = []
                if isinstance(panels_raw, list):
                    for p_raw in panels_raw:
                        if isinstance(p_raw, Mapping):
                            entry = EventAIPanelEntry.from_dict(p_raw)
                            if entry is not None:
                                panels.append(entry)
                new_events[ev.event_key] = ev
                new_panels[ev.event_key] = panels

        self._events = new_events
        self._panels = new_panels
        self._last_digest = digest

    def _save_locked(self) -> None:
        payload = {
            "version": 1,
            "events": {
                key: {
                    "event": ev.to_dict(),
                    "panels": [p.to_dict() for p in self._panels.get(key, [])],
                }
                for key, ev in self._events.items()
            },
        }
        serialized = json.dumps(payload, indent=2, ensure_ascii=False, default=str) + "\n"
        _atomic_write_text(self._path, serialized, prefix=".event_ai_panels.")
        self._last_digest = hashlib.sha256(serialized.encode("utf-8")).digest()

    @staticmethod
    def _sanitize_event(event: UniqueEvent) -> UniqueEvent:
        return UniqueEvent(
            event_key=event.event_key,
            source_kind=event.source_kind,
            native_id=event.native_id,
            scope=_normalize_scope(event.scope),
            title=_redact_text(event.title),
            severity=_redact_text(event.severity),
            status=_redact_text(event.status),
            timestamp=_redact_text(event.timestamp),
            summary=_redact_text(event.summary),
            metadata=_sanitize_metadata(event.metadata),
        )

    def upsert_event(self, event: UniqueEvent) -> bool:
        """Record a unique event if unseen. Returns ``True`` if newly seen, else ``False``."""
        sanitized = self._sanitize_event(event)
        stor = self._storage
        if stor is not None:
            is_new = stor.upsert_unique_event(sanitized.to_dict())
            with self._lock:
                self._events[sanitized.event_key] = sanitized
                self._panels.setdefault(sanitized.event_key, [])
                if is_new and self._has_explicit_path:
                    self._save_locked()
            return is_new
        with self._lock:
            self._reload_if_needed_locked()
            is_new = sanitized.event_key not in self._events
            self._events[sanitized.event_key] = sanitized
            self._panels.setdefault(sanitized.event_key, [])
            if is_new:
                self._save_locked()
            return is_new

    def mark_seen_batch(self, events: Sequence[UniqueEvent]) -> list[UniqueEvent]:
        """Deduplicate ``events`` in-batch and against persisted state; return newly seen only."""
        if not events:
            return []
        stor = self._storage
        if stor is not None:
            sanitized_batch = [self._sanitize_event(ev) for ev in events]
            inserted_dicts = stor.mark_events_seen_batch([ev.to_dict() for ev in sanitized_batch])
            newly_seen: list[UniqueEvent] = []
            for raw_ev_dict in inserted_dicts:
                ev = UniqueEvent.from_dict(raw_ev_dict)
                if ev is not None:
                    newly_seen.append(ev)
            with self._lock:
                for ev in newly_seen:
                    self._events[ev.event_key] = ev
                    self._panels.setdefault(ev.event_key, [])
                if newly_seen and self._has_explicit_path:
                    self._save_locked()
            return newly_seen
        with self._lock:
            self._reload_if_needed_locked()
            newly_seen = []
            seen_in_batch: set[str] = set()
            for raw_ev in events:
                ev = self._sanitize_event(raw_ev)
                if ev.event_key in seen_in_batch:
                    continue
                seen_in_batch.add(ev.event_key)
                if ev.event_key in self._events:
                    continue
                self._events[ev.event_key] = ev
                self._panels.setdefault(ev.event_key, [])
                newly_seen.append(ev)
            if newly_seen:
                self._save_locked()
            return newly_seen

    def attach_ai_response(
        self,
        event: UniqueEvent,
        result: InvestigationResult,
        *,
        auto_triggered: bool = False,
        chat_id: str = "",
        chat_title: str = "",
        analyst_id: str = "",
        persona_id: str = "",
        profile_name: str | None = None,
    ) -> EventAIPanelEntry:
        """Attach an ``InvestigationResult`` panel to ``event`` and persist atomically."""
        sanitized_event = self._sanitize_event(event)
        entry = EventAIPanelEntry(
            entry_id=uuid.uuid4().hex[:16],
            run_id=str(result.run_id or uuid.uuid4().hex[:16]),
            timestamp=str(result.timestamp or _utc_now_iso()),
            mode=result.mode,
            provider=_redact_text(str(result.provider or "")),
            model=_redact_text(str(result.model or "")),
            question=_redact_text(str(result.question or "")),
            answer_markdown=_redact_text(str(result.answer_markdown or "")),
            tool_calls=_sanitize_list_of_mappings(result.tool_calls or []),
            blocked_actions=_sanitize_list_of_mappings(result.blocked_actions or []),
            status=str(result.status or "completed"),
            auto_triggered=bool(auto_triggered),
            error=_redact_text(str(result.error or "")),
            chat_id=str(chat_id or "").strip()[:128],
            chat_title=_redact_text(str(chat_title or "").strip()[:256]),
            analyst_id=_redact_text(str(analyst_id or "").strip()[:128]),
            persona_id=str(persona_id or "").strip()[:128],
            thinking_steps=_sanitize_thinking_steps(getattr(result, "thinking_steps", None) or []),
        )
        stor = self._storage
        if stor is not None:
            active_prof = str(getattr(getattr(stor, "config", None), "profile_name", "default") or "default").strip() or "default"
            target_prof = str(profile_name or "").strip() or active_prof
            add_fn = stor.add_event_panel
            if "profile_name" in inspect.signature(add_fn).parameters:
                add_fn(
                    sanitized_event.event_key,
                    entry.to_dict(),
                    event_dict=sanitized_event.to_dict(),
                    profile_name=target_prof,
                )
            else:
                add_fn(
                    sanitized_event.event_key,
                    entry.to_dict(),
                    event_dict=sanitized_event.to_dict(),
                )
            if target_prof == active_prof:
                with self._lock:
                    self._events[sanitized_event.event_key] = sanitized_event
                    panel_list = self._panels.setdefault(sanitized_event.event_key, [])
                    panel_list.append(entry)
                    if self._has_explicit_path:
                        self._save_locked()
            return entry
        with self._lock:
            self._reload_if_needed_locked()
            self._events[sanitized_event.event_key] = sanitized_event
            panel_list = self._panels.setdefault(sanitized_event.event_key, [])
            panel_list.append(entry)
            self._save_locked()
        return entry

    def get_panels_map(
        self,
        event_keys: Sequence[str],
        *,
        chat_id: str | None = None,
    ) -> dict[str, list[EventAIPanelEntry]]:
        """Batch-return persisted AI panels keyed by ``event_key``."""
        clean_keys = list(dict.fromkeys(str(k or "").strip() for k in event_keys if str(k or "").strip()))
        out: dict[str, list[EventAIPanelEntry]] = {k: [] for k in clean_keys}
        if not clean_keys:
            return out
        stor = self._storage
        if stor is not None:
            raw_map = stor.get_event_panels_map(clean_keys, chat_id=chat_id)
            for key, raw_panels in raw_map.items():
                parsed_list: list[EventAIPanelEntry] = []
                for p_raw in raw_panels:
                    if isinstance(p_raw, Mapping):
                        parsed = EventAIPanelEntry.from_dict(p_raw)
                        if parsed is not None:
                            parsed_list.append(parsed)
                out[key] = parsed_list
            return out
        clean_cid = str(chat_id or "").strip() if chat_id is not None else None
        with self._lock:
            self._reload_if_needed_locked()
            for key in clean_keys:
                panels = list(self._panels.get(key, []))
                if clean_cid is not None:
                    if clean_cid in ("", "default"):
                        panels = [p for p in panels if str(p.chat_id or "") in ("", "default")]
                    else:
                        panels = [p for p in panels if p.chat_id == clean_cid]
                out[key] = panels
        return out

    def get_panels(
        self,
        event_key: str,
        *,
        chat_id: str | None = None,
    ) -> list[EventAIPanelEntry]:
        """Return persisted AI panels for ``event_key`` (optionally scoped to ``chat_id``)."""
        stor = self._storage
        if stor is not None:
            raw_panels = stor.get_event_panels(event_key, chat_id=chat_id)
            out: list[EventAIPanelEntry] = []
            for p_raw in raw_panels:
                if isinstance(p_raw, Mapping):
                    parsed = EventAIPanelEntry.from_dict(p_raw)
                    if parsed is not None:
                        out.append(parsed)
            return out
        with self._lock:
            self._reload_if_needed_locked()
            panels = list(self._panels.get(event_key, []))
            if chat_id is None:
                return panels
            clean_cid = str(chat_id or "").strip()
            if clean_cid in ("", "default"):
                return [p for p in panels if str(p.chat_id or "") in ("", "default")]
            return [p for p in panels if p.chat_id == clean_cid]

    def has_investigation(self, event_key: str) -> bool:
        """Return ``True`` if at least one AI panel is attached to ``event_key``."""
        stor = self._storage
        if stor is not None:
            return bool(stor.has_investigation(event_key))
        with self._lock:
            self._reload_if_needed_locked()
            return bool(self._panels.get(event_key))

    def query_investigated_keys(self) -> list[str]:
        """Return all event keys that currently have one or more attached AI panels."""
        stor = self._storage
        if stor is not None:
            return list(stor.query_investigated_keys())
        with self._lock:
            self._reload_if_needed_locked()
            return [key for key, panels in self._panels.items() if panels]

    def is_seen(self, event_key: str) -> bool:
        """Return ``True`` if ``event_key`` has already been tracked/seen."""
        stor = self._storage
        if stor is not None:
            return stor.get_unique_event(event_key) is not None
        with self._lock:
            self._reload_if_needed_locked()
            return event_key in self._events

    def get_event(self, event_key: str) -> UniqueEvent | None:
        """Return the stored ``UniqueEvent`` for ``event_key``, or ``None``."""
        stor = self._storage
        if stor is not None:
            raw = stor.get_unique_event(event_key)
            return UniqueEvent.from_dict(raw) if isinstance(raw, Mapping) else None
        with self._lock:
            self._reload_if_needed_locked()
            return self._events.get(event_key)

    def list_events(self, *, investigated_only: bool = False) -> list[UniqueEvent]:
        """List stored unique events, optionally filtered to those with AI panels."""
        stor = self._storage
        if stor is not None:
            raw_events = stor.list_unique_events(investigated_only=investigated_only)
            out: list[UniqueEvent] = []
            for raw in raw_events:
                ev = UniqueEvent.from_dict(raw) if isinstance(raw, Mapping) else None
                if ev is not None:
                    out.append(ev)
            return out
        with self._lock:
            self._reload_if_needed_locked()
            if not investigated_only:
                return list(self._events.values())
            return [
                ev
                for key, ev in self._events.items()
                if self._panels.get(key)
            ]

    def unmark_seen(self, event_key: str) -> bool:
        """Remove ``event_key`` from seen tracking only if it has no attached AI panels."""
        if not event_key:
            return False
        stor = self._storage
        if stor is not None:
            removed = stor.unmark_unique_event(event_key)
            if removed:
                with self._lock:
                    self._events.pop(event_key, None)
                    self._panels.pop(event_key, None)
                    if self._has_explicit_path:
                        self._save_locked()
            return removed
        with self._lock:
            self._reload_if_needed_locked()
            if event_key not in self._events:
                return False
            if self._panels.get(event_key):
                return False
            self._events.pop(event_key, None)
            self._panels.pop(event_key, None)
            self._save_locked()
            return True

    def clear(self, event_key: str | None = None) -> None:
        """Clear a single event or the entire store and persist atomically."""
        stor = self._storage
        if stor is not None:
            stor.clear_events_and_panels(event_key)
            with self._lock:
                if event_key is None:
                    self._events.clear()
                    self._panels.clear()
                else:
                    self._events.pop(event_key, None)
                    self._panels.pop(event_key, None)
                if self._has_explicit_path:
                    self._save_locked()
            return
        with self._lock:
            self._reload_if_needed_locked()
            if event_key is None:
                self._events.clear()
                self._panels.clear()
                self._save_locked()
                return
            existed = event_key in self._events or event_key in self._panels
            self._events.pop(event_key, None)
            self._panels.pop(event_key, None)
            if existed:
                self._save_locked()
