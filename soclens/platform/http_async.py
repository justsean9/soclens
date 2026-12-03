"""Shared async HTTP client pool (``httpx.AsyncClient``) with SOCLens SSL, proxy, wire-log, and cancellation hooks."""

from __future__ import annotations

import asyncio
import logging
import ssl
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlsplit

import httpx

from soclens import __version__
from soclens.agent.audit import redact_sensitive_data
from soclens.core_config.config import get_rf_verify_ssl, get_tls_min_version
from soclens.platform.perf import HAS_HTTP2, fast_json_loads

logger = logging.getLogger("soclens.platform.http_async")


def _build_ssl_context_or_bool(verify: bool | str) -> ssl.SSLContext | bool:
    if verify is False:
        return False
    if isinstance(verify, str) and verify.strip():
        ctx = ssl.create_default_context(cafile=verify.strip())
    else:
        ctx = ssl.create_default_context()
    ctx.minimum_version = get_tls_min_version()
    return ctx


class AsyncHTTPPool:
    """Thread/loop-aware pool of ``httpx.AsyncClient`` instances honoring SOCLens TLS & shutdown state."""

    def __init__(
        self,
        *,
        shutdown_event: threading.Event | None = None,
        wire_logger: Callable[[dict[str, Any]], None] | None = None,
        max_connections: int = 64,
        max_keepalive_connections: int = 32,
        default_timeout: float = 20.0,
    ) -> None:
        self._shutdown_event = shutdown_event
        self._wire_logger = wire_logger
        self._limits = httpx.Limits(
            max_connections=max(4, int(max_connections)),
            max_keepalive_connections=max(2, int(max_keepalive_connections)),
        )
        self._default_timeout = max(1.0, float(default_timeout))
        self._lock = threading.Lock()
        self._clients: dict[tuple[int, str], httpx.AsyncClient] = {}
        self._closed = False

    def _get_or_create_client(self, verify: bool | str | None = None) -> httpx.AsyncClient:
        if self._closed or (self._shutdown_event is not None and self._shutdown_event.is_set()):
            raise RuntimeError("AsyncHTTPPool is shutting down.")
        eff_verify = get_rf_verify_ssl() if verify is None else verify
        verify_key = str(eff_verify)
        loop = asyncio.get_running_loop()
        key = (id(loop), verify_key)
        with self._lock:
            existing = self._clients.get(key)
            if existing is not None and not existing.is_closed:
                return existing
            client = httpx.AsyncClient(
                verify=_build_ssl_context_or_bool(eff_verify),
                limits=self._limits,
                timeout=httpx.Timeout(self._default_timeout, connect=min(10.0, self._default_timeout)),
                headers={"User-Agent": f"SOCLens/{__version__}"},
                http2=HAS_HTTP2,
                follow_redirects=False,
                trust_env=True,
            )
            self._clients[key] = client
            return client

    async def request(
        self,
        method: str,
        url: str,
        *,
        service: str = "http_async",
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        json_body: Any = None,
        content: bytes | str | None = None,
        timeout: float | None = None,
        verify: bool | str | None = None,
        stop_event: threading.Event | None = None,
    ) -> httpx.Response:
        """Execute an async HTTP request with wire telemetry and cooperative cancellation."""
        if (self._shutdown_event is not None and self._shutdown_event.is_set()) or (
            stop_event is not None and stop_event.is_set()
        ):
            raise asyncio.CancelledError("HTTP request cancelled before dispatch.")

        client = self._get_or_create_client(verify=verify)
        req_timeout = (
            httpx.Timeout(float(timeout), connect=min(10.0, float(timeout)))
            if timeout is not None
            else None
        )
        parsed = urlsplit(url)
        safe_path = parsed.path or "/"
        t0 = time.perf_counter()
        status_code: int | None = None
        err_text: str | None = None

        req_coro = client.request(
            method.upper(),
            url,
            headers=dict(headers) if headers else None,
            params=dict(params) if params else None,
            json=json_body,
            content=content,
            timeout=req_timeout,
        )
        task = asyncio.create_task(req_coro)
        try:
            while not task.done():
                if (self._shutdown_event is not None and self._shutdown_event.is_set()) or (
                    stop_event is not None and stop_event.is_set()
                ):
                    task.cancel()
                    raise asyncio.CancelledError("HTTP request aborted by shutdown/stop signal.")
                done, _pending = await asyncio.wait({task}, timeout=0.2)
                if done:
                    break
            resp = await task
            status_code = resp.status_code
            return resp
        except BaseException as exc:
            err_text = str(redact_sensitive_data(str(exc)))
            raise
        finally:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            if self._wire_logger is not None:
                try:
                    self._wire_logger(
                        {
                            "service": service,
                            "method": method.upper(),
                            "host": parsed.hostname or "",
                            "path": safe_path,
                            "status_code": status_code,
                            "duration_ms": elapsed_ms,
                            "error": err_text,
                        }
                    )
                except Exception:
                    pass

    async def probe_url(
        self,
        url: str,
        *,
        service: str = "probe",
        headers: Mapping[str, str] | None = None,
        timeout: float = 8.0,
        verify: bool | str | None = None,
    ) -> dict[str, Any]:
        """Lightweight async reachability probe returning status and latency."""
        t0 = time.perf_counter()
        try:
            resp = await self.request(
                "GET",
                url,
                service=service,
                headers=headers,
                timeout=timeout,
                verify=verify,
            )
            return {
                "ok": resp.status_code < 500,
                "status_code": resp.status_code,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
        except Exception as exc:
            return {
                "ok": False,
                "status_code": None,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "error": str(redact_sensitive_data(str(exc))),
            }

    async def get_json(
        self,
        url: str,
        *,
        service: str = "http_async",
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        timeout: float | None = None,
        verify: bool | str | None = None,
        stop_event: threading.Event | None = None,
    ) -> tuple[int, Any]:
        """Execute an async GET and decode JSON via ``fast_json_loads``."""
        resp = await self.request(
            "GET",
            url,
            service=service,
            headers=headers,
            params=params,
            timeout=timeout,
            verify=verify,
            stop_event=stop_event,
        )
        return resp.status_code, fast_json_loads(resp.content)

    async def aclose(self) -> None:
        """Close all pooled ``httpx.AsyncClient`` instances on the current loop."""
        with self._lock:
            self._closed = True
            clients = list(self._clients.values())
            self._clients.clear()
        for client in clients:
            if not client.is_closed:
                try:
                    await client.aclose()
                except Exception:
                    pass

    def close_sync(self) -> None:
        """Mark pool closed and schedule/execute client teardown safely from sync cleanup."""
        with self._lock:
            self._closed = True
            items = list(self._clients.items())
            self._clients.clear()
        if not items:
            return
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        for (loop_id, _vkey), client in items:
            if client.is_closed:
                continue
            if running_loop is not None and id(running_loop) == loop_id and not running_loop.is_closed():
                running_loop.create_task(client.aclose())
            else:
                try:
                    asyncio.run(client.aclose())
                except Exception:
                    pass


__all__ = ["AsyncHTTPPool"]
