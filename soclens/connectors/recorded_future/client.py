"""Unified Recorded Future Core & Sandbox API client."""

from __future__ import annotations

from soclens.connectors.recorded_future.external_surfaces_mixin import (
    RecordedFutureExternalSurfacesMixin,
)


class RecordedFutureClient(RecordedFutureExternalSurfacesMixin):
    """Unified client for Recorded Future Core and Sandbox APIs.

    Implements persistent ``requests.Session`` pooling, ``Retry-After`` and
    jittered exponential backoff on ``429``/``5xx``/network failures, typed
    exceptions, 403 permission classification, and ``traceId`` JSONL logging.
    """
