"""Background AI triage queue for newly seen unique SOC events."""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from soclens.agent.orchestrator import InvestigationResult
from soclens.agent.policy import AIPolicyStore
from soclens.events.ai_panel_store import EventAIStore
from soclens.events.normalizers import (
    VALID_EVENT_SOURCE_KINDS,
    EventSourceKind,
    UniqueEvent,
    _normalize_scope,
    _utc_now_iso,
    infer_s1_source_kind,
    normalize_unique_event,
)

logger = logging.getLogger("soclens.events")

DEFAULT_BACKGROUND_TRIAGE_QUESTION: str = (
    "Perform an automatic read-only SOC triage of this newly observed event, "
    "assess severity and false-positive likelihood, and corroborate IOCs/hosts "
    "across enabled read-only sources."
)

CACHE_SOURCE_TO_EVENT_KIND: dict[str, EventSourceKind] = {
    "rf_alerts_24h": "rf_alert",
    "rf_playbook_24h": "rf_playbook",
    "es_notables_24h": "splunk_es",
    "s1_threats_24h": "s1_threat",
}

def normalize_cache_batch(
    cache_source: str,
    items: Sequence[Mapping[str, Any]],
    *,
    scope: str = "default",
) -> list[UniqueEvent]:
    """Normalize ``AlertCacheStore`` records for ``cache_source`` into ``UniqueEvent``s."""
    base_kind = CACHE_SOURCE_TO_EVENT_KIND.get(cache_source)
    if base_kind is None:
        return []

    normalized: list[UniqueEvent] = []
    for item in items:
        if not isinstance(item, Mapping):
            continue
        eff_kind: EventSourceKind = (
            infer_s1_source_kind(item) if cache_source == "s1_threats_24h" else base_kind
        )
        item_scope = scope
        if eff_kind == "splunk_es" and _normalize_scope(scope) == "default":
            candidate = _normalize_scope(item.get("tenant_id"))
            if candidate != "default":
                item_scope = candidate
        try:
            normalized.append(normalize_unique_event(eff_kind, item, scope=item_scope))
        except (TypeError, ValueError) as exc:
            logger.debug("Skipping un-normalizable %s item: %s", cache_source, exc)
    return normalized


class BackgroundTriageQueue:
    """Thread-safe async worker queue for policy-gated background SOC triage."""

    def __init__(
        self,
        orchestrator: Any,
        policy_store: AIPolicyStore,
        event_store: EventAIStore,
        on_complete: Callable[[UniqueEvent, InvestigationResult], None] | None = None,
        question: str = DEFAULT_BACKGROUND_TRIAGE_QUESTION,
        provider: str | None = None,
    ) -> None:
        self._orchestrator = orchestrator
        self._policy_store = policy_store
        self._event_store = event_store
        self._on_complete = on_complete
        self._question = question
        self._provider = provider

        self._cond = threading.Condition()
        self._enqueue_lock = threading.Lock()
        self._pending: deque[UniqueEvent] = deque()
        self._pending_keys: set[str] = set()
        self._in_progress_key: str | None = None
        self._in_progress_gen: int | None = None
        self._stopped = False
        self._stop_event = threading.Event()
        self._generation = 0
        self._worker: threading.Thread | None = None
        self._active_workers: list[threading.Thread] = []

    def start(self) -> None:
        """Start the background triage worker thread (idempotent)."""
        with self._cond:
            if self._worker is not None and self._worker.is_alive() and not self._stopped:
                return
            prev_workers = [w for w in self._active_workers if w.is_alive()]
            self._generation += 1
            generation = self._generation
            stop_event = threading.Event()
            self._stopped = False
            self._stop_event = stop_event
            worker = threading.Thread(
                target=self._worker_loop,
                args=(generation, stop_event, prev_workers),
                name=f"soclens-bg-triage-{generation}",
                daemon=True,
            )
            self._worker = worker
            self._active_workers = [*prev_workers, worker]
            worker.start()
            if self._pending:
                self._cond.notify_all()

    def _safe_unmark_seen(self, event_key: str) -> None:
        try:
            self._event_store.unmark_seen(event_key)
        except Exception:
            logger.exception("Failed to unmark seen event %s", event_key)

    def enqueue_batch(self, events: Sequence[UniqueEvent]) -> list[UniqueEvent]:
        """Queue newly flowing events when background triage is enabled; non-blocking."""
        if not events:
            return []
        with self._cond:
            if self._stopped:
                return []

        policy = self._policy_store.load()
        if policy.ai_kill_switch_active or not policy.background_triage_enabled:
            return []

        with self._enqueue_lock:
            policy = self._policy_store.load()
            if policy.ai_kill_switch_active or not policy.background_triage_enabled:
                return []
            unseen = self._event_store.mark_seen_batch(events)
            if not unseen:
                return []

            eligible = [
                ev for ev in unseen if not self._event_store.has_investigation(ev.event_key)
            ]
            if not eligible:
                return []

            queued: list[UniqueEvent] = []
            stopped_during_enqueue = False
            with self._cond:
                if self._stopped:
                    stopped_during_enqueue = True
                else:
                    for ev in eligible:
                        in_progress_same = (
                            ev.event_key == self._in_progress_key
                            and self._in_progress_gen == self._generation
                        )
                        if ev.event_key in self._pending_keys or in_progress_same:
                            continue
                        self._pending.append(ev)
                        self._pending_keys.add(ev.event_key)
                        queued.append(ev)
                    if queued:
                        self._cond.notify_all()
            if stopped_during_enqueue:
                for ev in eligible:
                    self._safe_unmark_seen(ev.event_key)
                return []
            return queued

    def enqueue_raw_batch(
        self,
        source_kind: EventSourceKind,
        items: Sequence[Mapping[str, Any]],
        *,
        scope: str = "default",
    ) -> list[UniqueEvent]:
        """Normalize raw payloads for ``source_kind`` and submit via ``enqueue_batch``."""
        if source_kind not in VALID_EVENT_SOURCE_KINDS:
            return []
        normalized: list[UniqueEvent] = []
        for item in items:
            if not isinstance(item, Mapping):
                continue
            try:
                normalized.append(normalize_unique_event(source_kind, item, scope=scope))
            except (TypeError, ValueError) as exc:
                logger.debug("Skipping malformed %s item in enqueue_raw_batch: %s", source_kind, exc)
        return self.enqueue_batch(normalized)

    def enqueue_cache_batch(
        self,
        cache_source: str,
        items: Sequence[Mapping[str, Any]],
        *,
        scope: str = "default",
    ) -> list[UniqueEvent]:
        """Normalize ``AlertCacheStore`` items for ``cache_source`` and submit to queue."""
        normalized = normalize_cache_batch(cache_source, items, scope=scope)
        return self.enqueue_batch(normalized)

    def pending_count(self) -> int:
        """Return count of queued + in-progress triage events."""
        with self._cond:
            return len(self._pending) + (1 if self._in_progress_key is not None else 0)

    def wait_idle(self, timeout: float | None = None) -> bool:
        """Block until the queue is empty and no event is currently in progress."""
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
        with self._cond:
            current = threading.current_thread()
            if current is self._worker or current in self._active_workers:
                return False
            while self._pending or self._in_progress_key is not None:
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return False
                    self._cond.wait(timeout=remaining)
                else:
                    self._cond.wait()
            return True

    def halt_and_drain(self, timeout: float = 0.2) -> int:
        """Immediately halt active background triage and clear pending queued events."""
        count = self.pending_count()
        self.stop(timeout=timeout)
        return count

    def stop(self, timeout: float = 5.0) -> None:
        """Signal shutdown, clear pending items, and wait up to ``timeout`` seconds."""
        with self._cond:
            self._stop_event.set()
            self._stopped = True
            cleared_events = list(self._pending)
            self._pending.clear()
            self._pending_keys.clear()
            self._cond.notify_all()
            worker = self._worker

        for ev in cleared_events:
            self._safe_unmark_seen(ev.event_key)

        if worker is not None and worker is not threading.current_thread():
            worker.join(timeout=max(0.0, timeout))

        with self._cond:
            self._active_workers = [w for w in self._active_workers if w.is_alive()]
            if self._worker is worker and (worker is None or not worker.is_alive()):
                self._worker = None
            self._cond.notify_all()

    def _worker_loop(
        self,
        generation: int,
        stop_event: threading.Event,
        prev_workers: Sequence[threading.Thread] = (),
    ) -> None:
        try:
            for prev in prev_workers:
                if prev is threading.current_thread():
                    continue
                while prev.is_alive():
                    if stop_event.is_set():
                        return
                    with self._cond:
                        if self._generation != generation:
                            return
                    prev.join(timeout=0.05)

            while True:
                with self._cond:
                    while (
                        not self._pending
                        and not stop_event.is_set()
                        and self._generation == generation
                    ):
                        self._cond.wait()
                    if stop_event.is_set() or self._generation != generation:
                        return
                    event = self._pending.popleft()
                    self._pending_keys.discard(event.event_key)
                    self._in_progress_key = event.event_key
                    self._in_progress_gen = generation

                try:
                    with self._cond:
                        stale_gen = self._generation != generation
                    if stop_event.is_set() or stale_gen:
                        self._safe_unmark_seen(event.event_key)
                        return
                    policy = self._policy_store.load()
                    if policy.ai_kill_switch_active or not policy.background_triage_enabled:
                        self._safe_unmark_seen(event.event_key)
                        continue

                    try:
                        result = self._orchestrator.investigate(
                            event_key=event.event_key,
                            event_context=event.to_llm_context(),
                            mode="full_investigation",
                            question=self._question,
                            provider=self._provider,
                            stop_event=stop_event,
                            auto_triggered=True,
                        )
                    except Exception as exc:
                        from soclens.agent.orchestrator import InvestigationResult

                        logger.exception("Background triage failed for %s", event.event_key)
                        result = InvestigationResult(
                            run_id=uuid.uuid4().hex,
                            event_key=event.event_key,
                            mode="full_investigation",
                            provider=self._provider or "unknown",
                            model="",
                            question=self._question,
                            answer_markdown="",
                            tool_calls=[],
                            blocked_actions=[],
                            status="error",
                            error=str(exc),
                            timestamp=_utc_now_iso(),
                        )

                    if result.status != "cancelled" and not stop_event.is_set():
                        try:
                            self._event_store.attach_ai_response(event, result, auto_triggered=True)
                        except Exception:
                            logger.exception(
                                "Failed to persist background triage response for %s",
                                event.event_key,
                            )

                        if self._on_complete is not None:
                            try:
                                self._on_complete(event, result)
                            except Exception:
                                logger.exception(
                                    "Background triage on_complete callback failed for %s",
                                    event.event_key,
                                )
                    else:
                        self._safe_unmark_seen(event.event_key)
                finally:
                    with self._cond:
                        if self._in_progress_gen == generation:
                            self._in_progress_key = None
                            self._in_progress_gen = None
                        self._cond.notify_all()
        finally:
            with self._cond:
                current = threading.current_thread()
                self._active_workers = [
                    w for w in self._active_workers if w is not current and w.is_alive()
                ]
                if self._worker is current and (
                    stop_event.is_set() or self._generation != generation
                ):
                    self._worker = None
                self._cond.notify_all()
