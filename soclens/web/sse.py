"""Server-Sent Events (SSE) broadcaster with control-plane priority protection and sequence IDs."""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import anyio
from starlette.requests import Request
from starlette.responses import StreamingResponse

if TYPE_CHECKING:
    from soclens.web.state import WebRuntimeState

CONTROL_PLANE_EVENTS: frozenset[str] = frozenset(
    {
        "status",
        "kill_switch",
        "ai_policy_updated",
        "ai_run_updated",
        "triage_update",
        "settings_updated",
        "cache_updated",
        "sync_status",
        "shutdown",
    }
)


def is_control_plane_event(event_type: str | None) -> bool:
    """Return True when ``event_type`` is a high-priority control-plane signal."""
    clean = str(event_type or "").strip().lower()
    return clean in CONTROL_PLANE_EVENTS


def format_sse(
    event_type: str,
    data: Any,
    *,
    event_id: str | None = None,
) -> str:
    """Format a single SSE frame with JSON payload."""
    lines: list[str] = []
    if event_id:
        lines.append(f"id: {event_id}")
    clean_event = (event_type or "message").strip() or "message"
    lines.append(f"event: {clean_event}")
    if isinstance(data, str):
        payload_text = data
    else:
        payload_text = json.dumps(data, ensure_ascii=False, default=str)
    for data_line in payload_text.splitlines() or [""]:
        lines.append(f"data: {data_line}")
    return "\n".join(lines) + "\n\n"


@dataclass(eq=False)
class _Subscriber:
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue[tuple[str, Any] | None]
    seq: int = field(default=0)

    def next_event_id(self) -> str:
        self.seq += 1
        return str(self.seq)


class SSEEventBus:
    """Thread-safe pub-sub broadcaster bridging sync workers to async SSE clients.

    Protects control-plane events (``kill_switch``, ``status``, ``ai_run_updated``,
    ``ai_policy_updated``, ``triage_update``, ``settings_updated``, ``shutdown``)
    from drop-oldest eviction during noisy ``log`` or ``ai_token`` bursts.
    """

    def __init__(
        self,
        *,
        max_queue_size: int = 256,
        on_subscribe: Callable[[], None] | None = None,
        on_empty: Callable[[], None] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._subscribers: set[_Subscriber] = set()
        self._max_queue_size = max(16, int(max_queue_size))
        self._closed = False
        self._ever_subscribed = False
        self._last_empty_at: float | None = None
        self._on_subscribe = on_subscribe
        self._on_empty = on_empty
        self._dropped_noisy_count = 0

    @property
    def dropped_noisy_count(self) -> int:
        return self._dropped_noisy_count

    def subscribe(self) -> _Subscriber:
        """Register the current event loop as a subscriber."""
        loop = asyncio.get_running_loop()
        sub = _Subscriber(
            loop=loop,
            queue=asyncio.Queue(maxsize=self._max_queue_size),
        )
        added = False
        with self._lock:
            if self._closed:
                sub.queue.put_nowait(None)
            else:
                self._subscribers.add(sub)
                self._ever_subscribed = True
                self._last_empty_at = None
                added = True
        if added and self._on_subscribe is not None:
            try:
                self._on_subscribe()
            except Exception:
                pass
        return sub

    def unsubscribe(self, sub: _Subscriber) -> None:
        """Remove a subscriber on client disconnect."""
        became_empty = False
        with self._lock:
            self._subscribers.discard(sub)
            became_empty = len(self._subscribers) == 0
            if became_empty and self._ever_subscribed:
                self._last_empty_at = time.monotonic()
        if became_empty and self._on_empty is not None:
            try:
                self._on_empty()
            except Exception:
                pass

    def idle_since_last_disconnect(self) -> float | None:
        """Return seconds elapsed since the last SSE subscriber disconnected, or ``None``."""
        with self._lock:
            if not self._ever_subscribed or self._subscribers or self._last_empty_at is None:
                return None
            return max(0.0, time.monotonic() - self._last_empty_at)

    def _evict_one_for_space(self, sub: _Subscriber, *, incoming_is_control: bool) -> bool:
        """Evict a queued noisy event first when full; protect control-plane signals."""
        raw_deque = getattr(sub.queue, "_queue", None)
        if raw_deque is not None:
            for existing in list(raw_deque):
                if existing is not None and not is_control_plane_event(existing[0]):
                    raw_deque.remove(existing)
                    self._dropped_noisy_count += 1
                    return True
            if not incoming_is_control:
                self._dropped_noisy_count += 1
                return False
        try:
            sub.queue.get_nowait()
            return True
        except asyncio.QueueEmpty:
            return True

    def _enqueue_on_subscriber(self, sub: _Subscriber, item: tuple[str, Any] | None) -> None:
        if sub.loop.is_closed():
            return
        incoming_is_control = item is None or is_control_plane_event(item[0])

        def _put() -> None:
            if sub.queue.full():
                freed = self._evict_one_for_space(sub, incoming_is_control=incoming_is_control)
                if not freed:
                    return
            try:
                sub.queue.put_nowait(item)
            except asyncio.QueueFull:
                pass

        try:
            sub.loop.call_soon_threadsafe(_put)
        except RuntimeError:
            pass

    def subscriber_count(self) -> int:
        """Return active SSE subscriber count."""
        with self._lock:
            return len(self._subscribers)

    def publish(self, event_type: str, data: Any) -> None:
        """Publish an SSE event from any thread or event loop."""
        with self._lock:
            if self._closed:
                return
            subs = list(self._subscribers)
        if not subs:
            return
        item = (event_type, data)
        for sub in subs:
            self._enqueue_on_subscriber(sub, item)

    def close_all(self) -> None:
        """Emit a shutdown event and terminate all active SSE streams."""
        with self._lock:
            self._closed = True
            subs = list(self._subscribers)
            self._subscribers.clear()
        if self._on_empty is not None:
            try:
                self._on_empty()
            except Exception:
                pass
        for sub in subs:
            self._enqueue_on_subscriber(sub, ("shutdown", {"ok": True, "shutting_down": True}))
            self._enqueue_on_subscriber(sub, None)


def create_events_stream_response(
    request: Request,
    runtime: WebRuntimeState,
    *,
    keepalive_seconds: float = 15.0,
) -> StreamingResponse:
    """Build a ``text/event-stream`` response for ``GET /api/events/stream``."""
    once_param = str(request.query_params.get("once", "")).strip().lower()
    once = once_param in ("1", "true", "yes")

    async def _event_generator() -> AsyncIterator[str]:
        initial_status = await anyio.to_thread.run_sync(runtime.get_status_payload)
        if once or runtime.shutdown_event.is_set():
            yield format_sse("status", initial_status, event_id="1")
            return

        sub = runtime.sse_bus.subscribe()
        try:
            yield format_sse("status", initial_status, event_id=sub.next_event_id())
            while not runtime.shutdown_event.is_set():
                try:
                    item = await asyncio.wait_for(sub.queue.get(), timeout=keepalive_seconds)
                except TimeoutError:
                    yield ": keepalive\n\n"
                    continue
                if item is None:
                    break
                ev_type, ev_data = item
                yield format_sse(ev_type, ev_data, event_id=sub.next_event_id())
                if ev_type == "shutdown":
                    break
        except asyncio.CancelledError:
            pass
        finally:
            runtime.sse_bus.unsubscribe(sub)

    return StreamingResponse(
        _event_generator(),
        status_code=200,
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-store",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
