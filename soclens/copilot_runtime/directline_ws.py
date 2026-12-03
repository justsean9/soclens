"""Direct Line WebSocket (streamUrl) consumer with <=250ms stop_event responsiveness and watermark sync."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from typing import Any

from websockets.sync.client import connect as ws_connect


class DirectLineWebSocketResult:
    """Result from consuming a Direct Line streamUrl WebSocket for a turn."""

    def __init__(
        self,
        *,
        completed: bool,
        activities: list[dict[str, Any]],
        watermark: str | None,
        cancelled: bool = False,
        fallback_reason: str = "",
    ) -> None:
        self.completed = completed
        self.activities = activities
        self.watermark = watermark
        self.cancelled = cancelled
        self.fallback_reason = fallback_reason


class DirectLineWebSocketConsumer:
    """Reads Direct Line activity batches from streamUrl with 250ms stop_event responsiveness."""

    def __init__(self, *, recv_poll_seconds: float = 0.25) -> None:
        self.recv_poll_seconds = max(0.05, min(float(recv_poll_seconds), 0.25))

    def consume_turn(
        self,
        stream_url: str,
        *,
        initial_watermark: str | None = None,
        timeout_seconds: float = 120.0,
        stop_event: threading.Event | None = None,
        is_cancelled_fn: Callable[[], bool] | None = None,
        is_turn_complete_fn: Callable[[list[dict[str, Any]]], bool] | None = None,
        on_activity_batch: Callable[[list[dict[str, Any]], str | None], None] | None = None,
    ) -> DirectLineWebSocketResult:
        collected: list[dict[str, Any]] = []
        watermark = initial_watermark
        deadline = time.monotonic() + max(1.0, float(timeout_seconds))

        def _aborted() -> bool:
            if stop_event is not None and stop_event.is_set():
                return True
            if is_cancelled_fn is not None and is_cancelled_fn():
                return True
            return False

        if _aborted():
            return DirectLineWebSocketResult(
                completed=False,
                activities=collected,
                watermark=watermark,
                cancelled=True,
                fallback_reason="cancelled",
            )

        try:
            with ws_connect(
                stream_url,
                open_timeout=min(10.0, timeout_seconds),
                close_timeout=1.0,
            ) as ws:
                while time.monotonic() < deadline:
                    if _aborted():
                        return DirectLineWebSocketResult(
                            completed=False,
                            activities=collected,
                            watermark=watermark,
                            cancelled=True,
                            fallback_reason="cancelled",
                        )
                    try:
                        raw = ws.recv(timeout=self.recv_poll_seconds)
                    except TimeoutError:
                        continue
                    except Exception as exc:
                        return DirectLineWebSocketResult(
                            completed=False,
                            activities=collected,
                            watermark=watermark,
                            fallback_reason=f"ws_recv_closed: {exc}",
                        )
                    if not raw:
                        continue
                    try:
                        payload = json.loads(raw)
                    except ValueError:
                        continue
                    if not isinstance(payload, dict):
                        continue
                    if payload.get("watermark"):
                        watermark = str(payload["watermark"])
                    batch = payload.get("activities")
                    if isinstance(batch, list):
                        dicts = [a for a in batch if isinstance(a, dict)]
                        if dicts:
                            collected.extend(dicts)
                            if on_activity_batch is not None:
                                on_activity_batch(dicts, watermark)
                            if is_turn_complete_fn is not None and is_turn_complete_fn(dicts):
                                return DirectLineWebSocketResult(
                                    completed=True,
                                    activities=collected,
                                    watermark=watermark,
                                )
        except Exception as exc:
            return DirectLineWebSocketResult(
                completed=False,
                activities=collected,
                watermark=watermark,
                fallback_reason=f"ws_connect_failed: {exc}",
            )

        return DirectLineWebSocketResult(
            completed=False,
            activities=collected,
            watermark=watermark,
            fallback_reason="ws_timeout",
        )
