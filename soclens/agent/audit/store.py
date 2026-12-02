"""OCSF-aligned forensic AuditEntry model and persistent AuditLogStore."""

from __future__ import annotations

import contextlib
import contextvars
import json
import os
import threading
import uuid
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import (
    dataclass,
    field,
)
from datetime import (
    UTC,
    datetime,
)
from pathlib import Path
from typing import TYPE_CHECKING, Any

from soclens.core_config.config import get_workspace_dir
from soclens.platform.perf import fast_json_dumps, fast_json_loads

if TYPE_CHECKING:
    from soclens.storage_repos import StorageManager
from .redaction import redact_sensitive_data
from .types import (
    VALID_AUDIT_EVENT_TYPES,
    AuditEventType,
    logger,
)


@dataclass(frozen=True)
class AuditEntry:
    """Structured immutable record in the persistent SOC agent audit log."""

    entry_id: str
    timestamp: str
    run_id: str
    event_key: str
    provider: str
    mode: str
    event_type: AuditEventType
    tool_name: str = ""
    allowed: bool | None = None
    reason: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    analyst_id: str = ""
    workstation_id: str = ""

    def to_ocsf(self, *, version: str | None = None) -> dict[str, Any]:
        """Convert this audit entry into an OCSF v1.3.0 compliant event dictionary."""
        from soclens.events.ocsf import audit_entry_to_ocsf

        return audit_entry_to_ocsf(self, version=version)

    def to_dict(self, *, include_ocsf: bool = True) -> dict[str, Any]:
        """Convert entry into a JSON-serializable dictionary."""
        out: dict[str, Any] = {
            "entry_id": self.entry_id,
            "timestamp": self.timestamp,
            "run_id": self.run_id,
            "event_key": self.event_key,
            "provider": self.provider,
            "mode": self.mode,
            "event_type": self.event_type,
            "tool_name": self.tool_name,
            "allowed": self.allowed,
            "reason": self.reason,
            "payload": dict(self.payload),
            "analyst_id": self.analyst_id,
            "workstation_id": self.workstation_id,
        }
        if include_ocsf:
            out["ocsf"] = self.to_ocsf()
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> AuditEntry | None:
        """Reconstruct an ``AuditEntry`` from parsed JSON, returning ``None`` if invalid."""
        event_type_raw = raw.get("event_type")
        if not isinstance(event_type_raw, str) or event_type_raw not in VALID_AUDIT_EVENT_TYPES:
            return None
        event_type: AuditEventType = event_type_raw  # type: ignore[assignment]

        entry_id = raw.get("entry_id")
        timestamp = raw.get("timestamp")
        if not isinstance(entry_id, str) or not isinstance(timestamp, str):
            return None

        allowed_raw = raw.get("allowed")
        allowed: bool | None = allowed_raw if isinstance(allowed_raw, bool) else None

        payload_raw = raw.get("payload")
        payload: dict[str, Any] = (
            dict(payload_raw) if isinstance(payload_raw, Mapping) else {}
        )

        return cls(
            entry_id=entry_id,
            timestamp=timestamp,
            run_id=str(raw.get("run_id") or ""),
            event_key=str(raw.get("event_key") or ""),
            provider=str(raw.get("provider") or ""),
            mode=str(raw.get("mode") or ""),
            event_type=event_type,
            tool_name=str(raw.get("tool_name") or ""),
            allowed=allowed,
            reason=str(raw.get("reason") or ""),
            payload=payload,
            analyst_id=str(raw.get("analyst_id") or ""),
            workstation_id=str(raw.get("workstation_id") or ""),
        )


_IN_ORCHESTRATOR_TRANSCRIPT: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "_IN_ORCHESTRATOR_TRANSCRIPT", default=False
)
_STANDALONE_TRANSCRIPT_LOCK = threading.RLock()


@contextlib.contextmanager
def orchestrator_transcript_scope() -> Iterator[None]:
    """Mark the current execution scope as audited by ``SocAgentOrchestrator``."""
    tok = _IN_ORCHESTRATOR_TRANSCRIPT.set(True)
    try:
        yield
    finally:
        _IN_ORCHESTRATOR_TRANSCRIPT.reset(tok)


def is_in_orchestrator_transcript_scope() -> bool:
    """Return True when already inside an orchestrator-audited LLM call."""
    return bool(_IN_ORCHESTRATOR_TRANSCRIPT.get())


def _readable_ai_log_enabled() -> bool:
    val = str(os.environ.get("SOCLENS_READABLE_AI_LOG", "1") or "1").strip().lower()
    return val not in ("0", "false", "no", "off")


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _format_readable_markdown_block(sanitized: AuditEntry) -> str:
    """Render a clean, unescaped Markdown section for ``prompt`` or ``llm_response``."""
    payload = sanitized.payload if isinstance(sanitized.payload, Mapping) else {}
    header_bits = [
        f"**Time (UTC):** `{sanitized.timestamp}`",
        f"**Run ID:** `{sanitized.run_id or '-'}`",
        f"**Provider:** `{sanitized.provider or '-'}`",
    ]
    model_val = str(payload.get("model") or "").strip()
    if model_val:
        header_bits.append(f"**Model:** `{model_val}`")
    if sanitized.mode:
        header_bits.append(f"**Mode:** `{sanitized.mode}`")
    if sanitized.event_key:
        header_bits.append(f"**Event / Session:** `{sanitized.event_key}`")
    conv_val = str(payload.get("conversation_id") or "").strip()
    if conv_val:
        header_bits.append(f"**Conversation ID:** `{conv_val}`")
    turn_val = payload.get("turn")
    if turn_val is not None:
        header_bits.append(f"**Turn:** `{turn_val}`")
    if "done" in payload:
        header_bits.append(f"**Done:** `{bool(payload.get('done'))}`")

    lines: list[str] = [
        f"## [{sanitized.timestamp}] {sanitized.event_type.upper()} — {sanitized.provider or 'llm'}",
        " | ".join(header_bits),
        "",
    ]
    if sanitized.event_type == "prompt":
        sys_p = str(payload.get("system_prompt") or "").strip()
        if sys_p:
            lines.extend([
                "### System Prompt",
                "````text",
                sys_p,
                "````",
                "",
            ])
        msgs = payload.get("messages")
        if isinstance(msgs, Sequence) and not isinstance(msgs, (str, bytes)):
            lines.append("### Sent Messages")
            for idx, m in enumerate(msgs, 1):
                if isinstance(m, Mapping):
                    role = str(m.get("role") or "user")
                    m_content = str(m.get("content") or "")
                else:
                    role = "message"
                    m_content = str(m)
                lines.extend([
                    f"#### Message {idx} (`{role}`)",
                    "````text",
                    m_content,
                    "````",
                    "",
                ])
        elif payload.get("turn_text"):
            lines.extend([
                "### Sent Turn Text",
                "````text",
                str(payload.get("turn_text") or ""),
                "````",
                "",
            ])
    else:
        act_summary = payload.get("activity_summary")
        if isinstance(act_summary, Sequence) and not isinstance(act_summary, (str, bytes)) and act_summary:
            lines.append("### Copilot Activity Trace")
            for item in act_summary[:40]:
                lines.append(f"- `{item}`")
            lines.append("")

        thinking = str(payload.get("thinking") or "").strip()
        if thinking:
            lines.extend([
                "### Thinking / Sandbox Intermediate Steps",
                "````text",
                thinking,
                "````",
                "",
            ])

        tcs = payload.get("tool_calls")
        if isinstance(tcs, Sequence) and not isinstance(tcs, (str, bytes)) and tcs:
            lines.extend([
                "### Tool Calls Requested",
                "````json",
                json.dumps(list(tcs), indent=2, ensure_ascii=False, default=str),
                "````",
                "",
            ])

        content = str(payload.get("content") or "").strip()
        lines.append("### Final Response")
        if content:
            lines.append(content)
        else:
            lines.append("*(empty visible response — see thinking/tool calls above)*")
        lines.append("")

    return "\n".join(lines) + "\n"


def append_standalone_llm_transcript(
    *,
    provider: str,
    model: str,
    system_prompt: str | None,
    messages: Sequence[Mapping[str, Any]] | None,
    turn_text: str | None = None,
    response: Mapping[str, Any],
    log_dir: Path | str | None = None,
) -> Path | None:
    """Write a clean Markdown disk transcript for standalone ``LocalLLMClient.chat`` calls (no DB writes)."""
    if not _readable_ai_log_enabled():
        return None
    try:
        target_dir = (
            Path(log_dir).expanduser()
            if log_dir is not None
            else (get_workspace_dir() / "logs" / "ai_responses")
        )
        run_id = f"chat-{uuid.uuid4().hex[:10]}"
        ts = _utc_now_iso()
        day_slug = ts[:10] if len(ts) >= 10 else datetime.now(UTC).strftime("%Y-%m-%d")
        conv_id = str(response.get("conversation_id") or "")
        raw_prompt_payload: dict[str, Any] = {
            "model": model,
            "conversation_id": conv_id,
            "system_prompt": system_prompt or "",
            "messages": [dict(m) for m in (messages or []) if isinstance(m, Mapping)],
        }
        if turn_text:
            raw_prompt_payload["turn_text"] = turn_text
        red_prompt = redact_sensitive_data(raw_prompt_payload)
        prompt_entry = AuditEntry(
            entry_id=uuid.uuid4().hex[:16],
            timestamp=ts,
            run_id=run_id,
            event_key="standalone_chat",
            provider=str(redact_sensitive_data(provider or "")),
            mode="direct_chat",
            event_type="prompt",
            payload=dict(red_prompt) if isinstance(red_prompt, Mapping) else {},
        )
        raw_resp_payload: dict[str, Any] = {
            "model": str(response.get("model") or model or ""),
            "conversation_id": conv_id,
            "content": str(response.get("content") or ""),
            "thinking": str(response.get("thinking") or ""),
            "tool_calls": response.get("tool_calls") or [],
            "activity_summary": response.get("activity_summary") or [],
            "done": bool(response.get("done", True)),
        }
        red_resp = redact_sensitive_data(raw_resp_payload)
        resp_entry = AuditEntry(
            entry_id=uuid.uuid4().hex[:16],
            timestamp=ts,
            run_id=run_id,
            event_key="standalone_chat",
            provider=str(redact_sensitive_data(provider or "")),
            mode="direct_chat",
            event_type="llm_response",
            payload=dict(red_resp) if isinstance(red_resp, Mapping) else {},
        )
        prompt_md = _format_readable_markdown_block(prompt_entry)
        resp_md = _format_readable_markdown_block(resp_entry)
        combined = f"# Latest SOCLens AI Response\n\n{prompt_md}\n{resp_md}"
        daily_path = target_dir / f"{day_slug}.md"
        latest_path = target_dir / "latest.md"
        tmp_latest = target_dir / f".latest.{uuid.uuid4().hex[:8]}.tmp"
        with _STANDALONE_TRANSCRIPT_LOCK:
            target_dir.mkdir(parents=True, exist_ok=True)
            with daily_path.open("a", encoding="utf-8") as fh:
                fh.write(prompt_md + "\n" + resp_md + "\n")
                fh.flush()
            tmp_latest.write_text(combined, encoding="utf-8")
            tmp_latest.replace(latest_path)
        return latest_path
    except Exception as exc:
        logger.debug("Failed writing standalone readable AI transcript: %s", exc)
        return None


class AuditLogStore:
    """Thread-safe, secret-redacting audit log store (DB-backed or JSONL)."""

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        storage: StorageManager | None = None,
        full_llm_log_path: Path | str | None = None,
    ) -> None:
        self._has_explicit_path = path is not None
        if path is not None:
            self._path = Path(path).expanduser()
        else:
            self._path = get_workspace_dir() / ".soclens_cache" / "ai_audit.jsonl"
        self._full_llm_path = (
            Path(full_llm_log_path).expanduser()
            if full_llm_log_path is not None
            else self._derive_full_llm_path(self._path)
        )
        self._storage: StorageManager | None = storage
        self._lock = threading.RLock()
        self._async_cond = threading.Condition()
        self._async_queue: list[AuditEntry] = []
        self._async_thread: threading.Thread | None = None
        self._async_closed = False

    @staticmethod
    def _derive_full_llm_path(audit_path: Path) -> Path:
        if audit_path.parent.name == ".soclens_cache":
            return audit_path.parent.parent / "logs" / "llm_full_audit.jsonl"
        return audit_path.with_name("llm_full_audit.jsonl")

    @property
    def path(self) -> Path:
        return self._path

    @property
    def full_llm_path(self) -> Path:
        return self._full_llm_path

    @property
    def readable_llm_dir(self) -> Path:
        return self._full_llm_path.parent / "ai_responses"

    @property
    def latest_response_path(self) -> Path:
        return self.readable_llm_dir / "latest.md"

    @property
    def storage(self) -> StorageManager | None:
        return self._storage

    def rebind_storage(self, storage: StorageManager | None) -> None:
        """Thread-safely rebind the backing ``StorageManager``."""
        self.flush()
        with self._lock:
            self._storage = storage

    def rebind_path(self, path: Path | str) -> None:
        """Thread-safely rebind this audit store to a new JSONL file path."""
        self.flush()
        new_path = Path(path).expanduser()
        with self._lock:
            self._path = new_path
            self._full_llm_path = self._derive_full_llm_path(new_path)
            self._has_explicit_path = True

    def _ensure_async_worker_locked(self) -> None:
        if self._async_closed:
            return
        if self._async_thread is None or not self._async_thread.is_alive():
            self._async_thread = threading.Thread(
                target=self._async_flush_loop,
                name="soclens-audit-batcher",
                daemon=True,
            )
            self._async_thread.start()

    def _async_flush_loop(self) -> None:
        while True:
            with self._async_cond:
                if not self._async_queue and not self._async_closed:
                    self._async_cond.wait(timeout=0.20)
                elif len(self._async_queue) < 32 and not self._async_closed:
                    self._async_cond.wait(timeout=0.20)
                batch = list(self._async_queue)
                self._async_queue.clear()
                closed = self._async_closed
            if batch:
                with contextlib.suppress(Exception):
                    self.append_many(batch)
            if closed:
                with self._async_cond:
                    if not self._async_queue:
                        return

    def enqueue_async(self, entry: AuditEntry) -> None:
        """Queue an ``AuditEntry`` for batched background persistence (non-blocking)."""
        with self._async_cond:
            if self._async_closed:
                return
            self._async_queue.append(entry)
            self._ensure_async_worker_locked()
            if len(self._async_queue) >= 32:
                self._async_cond.notify_all()

    def flush(self) -> int:
        """Synchronously flush any queued async audit entries."""
        with self._async_cond:
            batch = list(self._async_queue)
            self._async_queue.clear()
        if not batch:
            return 0
        self.append_many(batch)
        return len(batch)

    def close(self) -> None:
        """Flush pending async audit entries and stop the background batcher."""
        with self._async_cond:
            self._async_closed = True
            self._async_cond.notify_all()
            t = self._async_thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=2.0)
        self.flush()

    def _sanitize_entry(self, entry: AuditEntry) -> AuditEntry:
        entry_id = entry.entry_id.strip() if isinstance(entry.entry_id, str) else ""
        if not entry_id:
            entry_id = uuid.uuid4().hex[:16]

        timestamp = entry.timestamp.strip() if isinstance(entry.timestamp, str) else ""
        if not timestamp:
            timestamp = _utc_now_iso()

        raw_payload = dict(entry.payload) if isinstance(entry.payload, Mapping) else {}
        redacted_payload_obj = redact_sensitive_data(raw_payload)
        redacted_payload: dict[str, Any] = (
            dict(redacted_payload_obj) if isinstance(redacted_payload_obj, Mapping) else {}
        )

        stor = self._storage
        raw_analyst = entry.analyst_id or (stor.config.analyst_id if stor is not None else "")
        raw_ws = entry.workstation_id or (stor.config.workstation_id if stor is not None else "")

        return AuditEntry(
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
            analyst_id=str(redact_sensitive_data(raw_analyst or "")),
            workstation_id=str(redact_sensitive_data(raw_ws or "")),
        )

    def _write_entries_jsonl(self, entries: tuple[AuditEntry, ...] | list[AuditEntry]) -> None:
        if not entries:
            return
        payload = "".join(fast_json_dumps(e.to_dict()) + "\n" for e in entries)
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()

    def append(self, entry: AuditEntry) -> AuditEntry:
        """Redact sensitive values in ``entry`` and persist to storage and/or JSONL."""
        sanitized = self._sanitize_entry(entry)
        stor = self._storage
        if stor is not None:
            sanitized = stor.append_audit_entry(sanitized)
            if not self._has_explicit_path:
                return sanitized

        self._write_entries_jsonl([sanitized])
        return sanitized

    def append_many(self, entries: tuple[AuditEntry, ...] | list[AuditEntry]) -> list[AuditEntry]:
        """Redact sensitive values in ``entries`` and persist in a single batch."""
        if not entries:
            return []
        sanitized_list = [self._sanitize_entry(e) for e in entries]
        stor = self._storage
        if stor is not None:
            batch_fn = getattr(stor, "append_audit_entries", None)
            if callable(batch_fn):
                sanitized_list = list(batch_fn(sanitized_list))
            else:
                sanitized_list = [stor.append_audit_entry(e) for e in sanitized_list]
            if not self._has_explicit_path:
                return sanitized_list

        self._write_entries_jsonl(sanitized_list)
        return sanitized_list

    def count(self, *, limit: int = 500) -> int:
        """Return bounded count of stored audit entries."""
        if limit <= 0:
            return 0
        self.flush()
        stor = self._storage
        if stor is not None:
            cnt_fn = getattr(stor, "count_audit_entries", None)
            if callable(cnt_fn):
                return int(cnt_fn(limit=limit))
        return len(self.query(limit=limit))

    def append_full_llm(self, entry: AuditEntry) -> AuditEntry:
        """Redact sensitive values and write an uncapped OCSF LLM audit entry to local disk."""
        entry_id = entry.entry_id.strip() if isinstance(entry.entry_id, str) else ""
        if not entry_id:
            entry_id = uuid.uuid4().hex[:16]

        timestamp = entry.timestamp.strip() if isinstance(entry.timestamp, str) else ""
        if not timestamp:
            timestamp = _utc_now_iso()

        raw_payload = dict(entry.payload) if isinstance(entry.payload, Mapping) else {}
        redacted_payload_obj = redact_sensitive_data(raw_payload)
        redacted_payload: dict[str, Any] = (
            dict(redacted_payload_obj) if isinstance(redacted_payload_obj, Mapping) else {}
        )

        stor = self._storage
        raw_analyst = entry.analyst_id or (stor.config.analyst_id if stor is not None else "")
        raw_ws = entry.workstation_id or (stor.config.workstation_id if stor is not None else "")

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
            analyst_id=str(redact_sensitive_data(raw_analyst or "")),
            workstation_id=str(redact_sensitive_data(raw_ws or "")),
        )

        line = fast_json_dumps(sanitized.to_dict(include_ocsf=True)) + "\n"
        with self._lock:
            self._full_llm_path.parent.mkdir(parents=True, exist_ok=True)
            with self._full_llm_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
            if _readable_ai_log_enabled() and sanitized.event_type in ("prompt", "llm_response"):
                self._write_readable_markdown_locked(sanitized)
        return sanitized

    def _write_readable_markdown_locked(self, sanitized: AuditEntry) -> None:
        """Write clean human-readable Markdown transcripts alongside ``llm_full_audit.jsonl`` (no DB writes)."""
        try:
            out_dir = self.readable_llm_dir
            out_dir.mkdir(parents=True, exist_ok=True)
            md_block = _format_readable_markdown_block(sanitized)
            day_slug = (
                sanitized.timestamp[:10]
                if len(sanitized.timestamp) >= 10
                else datetime.now(UTC).strftime("%Y-%m-%d")
            )
            daily_path = out_dir / f"{day_slug}.md"
            with daily_path.open("a", encoding="utf-8") as fh:
                fh.write(md_block + "\n")
                fh.flush()
            if sanitized.event_type == "prompt":
                self._last_prompt_md_by_run = getattr(self, "_last_prompt_md_by_run", {})
                if len(self._last_prompt_md_by_run) > 32:
                    self._last_prompt_md_by_run.clear()
                self._last_prompt_md_by_run[sanitized.run_id] = md_block
            elif sanitized.event_type == "llm_response":
                prior_prompt = getattr(self, "_last_prompt_md_by_run", {}).get(sanitized.run_id, "")
                latest_doc = "# Latest SOCLens AI Response\n\n"
                if prior_prompt:
                    latest_doc += prior_prompt + "\n"
                latest_doc += md_block
                latest_path = out_dir / "latest.md"
                tmp_latest = out_dir / f".latest.{uuid.uuid4().hex[:8]}.tmp"
                tmp_latest.write_text(latest_doc, encoding="utf-8")
                tmp_latest.replace(latest_path)
        except Exception as exc:
            logger.debug("Failed writing readable AI response Markdown: %s", exc)

    def query(
        self,
        *,
        event_key: str | None = None,
        run_id: str | None = None,
        event_type: str | None = None,
        event_types: tuple[str, ...] | list[str] | set[str] | frozenset[str] | None = None,
        exclude_event_types: tuple[str, ...] | list[str] | set[str] | frozenset[str] | None = None,
        blocked_only: bool = False,
        limit: int = 500,
    ) -> list[AuditEntry]:
        """Query persisted audit log entries with optional filters."""
        if limit <= 0:
            return []
        self.flush()
        stor = self._storage
        if stor is not None:
            return stor.query_audit_entries(
                event_key=event_key,
                run_id=run_id,
                event_type=event_type,
                event_types=event_types,
                exclude_event_types=exclude_event_types,
                blocked_only=blocked_only,
                limit=limit,
            )

        with self._lock:
            if not self._path.is_file():
                return []
            try:
                lines = self._path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError as exc:
                logger.warning("Failed to read AI audit log %s: %s", self._path, exc)
                return []

        ev_include = set(event_types) if event_types is not None else None
        ev_exclude = set(exclude_event_types) if exclude_event_types is not None else None
        matched: list[AuditEntry] = []
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                raw = fast_json_loads(stripped)
            except ValueError:
                logger.warning("Skipping corrupt JSONL line %d in %s.", idx, self._path)
                continue
            if not isinstance(raw, Mapping):
                continue
            entry = AuditEntry.from_dict(raw)
            if entry is None:
                continue
            if event_key is not None and entry.event_key != event_key:
                continue
            if run_id is not None and entry.run_id != run_id:
                continue
            if event_type is not None and entry.event_type != event_type:
                continue
            if ev_include is not None and entry.event_type not in ev_include:
                continue
            if ev_exclude is not None and entry.event_type in ev_exclude:
                continue
            if blocked_only and not (
                entry.event_type == "blocked_action" or entry.allowed is False
            ):
                continue
            matched.append(entry)

        return matched[-limit:]
