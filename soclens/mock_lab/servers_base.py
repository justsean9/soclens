"""Base configurable loopback HTTP mock server with latency, auth, and wire logging."""

from __future__ import annotations

import copy
import http.server
import json
import threading
import time
import urllib.parse
from collections import deque
from collections.abc import Mapping
from typing import Any

from .pseudonymizer import (
    _MAX_WIRE_LOG_ENTRIES,
    MockEndpointConfig,
    _now_iso,
    logger,
)


def _rf_error(status: int, message: str, name: str = "Error") -> dict[str, Any]:
    return {"error": {"status": status, "message": message, "name": name}}


def _header_ci(headers: Mapping[str, str], target: str) -> str:
    low = target.lower()
    for k, v in headers.items():
        if str(k).lower() == low:
            return str(v)
    return ""


class _ConfigurableMockHTTPServer:
    """Thread-safe pure-Python loopback HTTP mock server with configurable port/auth/latency."""

    service_name: str = "mock"

    def __init__(self, config: MockEndpointConfig, initial_state: dict[str, Any] | None = None) -> None:
        self._lock = threading.RLock()
        self.config = config.normalized(service=self.service_name)
        self.state: dict[str, Any] = copy.deepcopy(initial_state) if isinstance(initial_state, dict) else {}
        self.requests_log: deque[dict[str, Any]] = deque(maxlen=_MAX_WIRE_LOG_ENTRIES)
        self._httpd: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.host: str = self.config.host
        self.port: int = int(self.config.port)
        self.base_url: str = f"http://{self.host}:{self.port}" if self.port else ""

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._httpd is not None and self._thread is not None and self._thread.is_alive()

    def load_state(self, new_state: dict[str, Any]) -> None:
        with self._lock:
            self.state = copy.deepcopy(new_state)

    def update_config(self, new_config: MockEndpointConfig) -> bool:
        """Update config; returns True if socket restart is required (host/port changed)."""
        norm = new_config.normalized(service=self.service_name)
        with self._lock:
            need_restart = self.is_running and (
                norm.host != self.host
                or (norm.port != 0 and norm.port != self.port)
                or (not norm.enabled)
            )
            self.config = norm
        if need_restart:
            self.stop()
            if norm.enabled:
                self.start()
            return True
        return False

    def get_wire_logs(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self.requests_log)
        eff = max(1, min(int(limit), _MAX_WIRE_LOG_ENTRIES))
        return list(reversed(items[-eff:]))

    def start(self) -> str:
        with self._lock:
            if self.is_running:
                return self.base_url
            owner = self

            class _Handler(http.server.BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                    return

                def _dispatch(self, method: str) -> None:
                    start_ts = time.perf_counter()
                    parsed = urllib.parse.urlsplit(self.path)
                    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
                    headers = {k: v for k, v in self.headers.items()}
                    raw_len = self.headers.get("Content-Length")
                    raw_body = b""
                    if raw_len:
                        try:
                            n = int(raw_len)
                            if n > 0:
                                raw_body = self.rfile.read(n)
                        except ValueError:
                            raw_body = b""
                    ctype = _header_ci(headers, "Content-Type").lower()
                    json_body: Any = None
                    form_data: dict[str, list[str]] = {}
                    if raw_body:
                        if "application/x-www-form-urlencoded" in ctype:
                            form_data = urllib.parse.parse_qs(
                                raw_body.decode("utf-8", errors="replace"),
                                keep_blank_values=True,
                            )
                        else:
                            try:
                                json_body = json.loads(raw_body.decode("utf-8"))
                            except ValueError:
                                json_body = None

                    lat_ms = owner.config.latency_ms
                    if lat_ms > 0 and parsed.path != "/_mock/status":
                        time.sleep(lat_ms / 1000.0)

                    with owner._lock:
                        status, payload, resp_headers = owner._handle_request_locked(
                            method=method,
                            path=parsed.path,
                            query=query,
                            headers=headers,
                            json_body=json_body,
                            form_data=form_data,
                        )
                        dur_ms = round((time.perf_counter() - start_ts) * 1000.0, 2)
                        owner.requests_log.append(
                            {
                                "timestamp": _now_iso(),
                                "method": method,
                                "path": parsed.path,
                                "query": parsed.query[:160] if parsed.query else "",
                                "status": int(status),
                                "duration_ms": dur_ms,
                            }
                        )

                    if isinstance(payload, (bytes, bytearray)):
                        body_bytes = bytes(payload)
                        default_ct = "application/octet-stream"
                    elif isinstance(payload, str):
                        body_bytes = payload.encode("utf-8")
                        default_ct = "text/plain; charset=utf-8"
                    else:
                        body_bytes = json.dumps(payload).encode("utf-8")
                        default_ct = "application/json; charset=utf-8"

                    self.send_response(status)
                    final_headers = dict(resp_headers or {})
                    if not any(k.lower() == "content-type" for k in final_headers):
                        final_headers["Content-Type"] = default_ct
                    final_headers["Content-Length"] = str(len(body_bytes))
                    final_headers["Connection"] = "close"
                    for hk, hv in final_headers.items():
                        self.send_header(hk, hv)
                    self.end_headers()
                    if method != "HEAD" and body_bytes:
                        self.wfile.write(body_bytes)

                def do_GET(self) -> None:  # noqa: N802
                    self._dispatch("GET")

                def do_HEAD(self) -> None:  # noqa: N802
                    self._dispatch("HEAD")

                def do_POST(self) -> None:  # noqa: N802
                    self._dispatch("POST")

                def do_PUT(self) -> None:  # noqa: N802
                    self._dispatch("PUT")

                def do_DELETE(self) -> None:  # noqa: N802
                    self._dispatch("DELETE")

            class _ReusableServer(http.server.ThreadingHTTPServer):
                allow_reuse_address = True
                daemon_threads = True

            httpd = _ReusableServer((self.config.host, int(self.config.port)), _Handler)
            self._httpd = httpd
            self.host = str(httpd.server_address[0])
            self.port = int(httpd.server_address[1])
            self.base_url = f"http://{self.host}:{self.port}"
            th = threading.Thread(
                target=httpd.serve_forever,
                kwargs={"poll_interval": 0.25},
                name=f"soclens-mock-{self.service_name}",
                daemon=True,
            )
            self._thread = th
            th.start()
            logger.info("Started %s mock HTTP API at %s", self.service_name, self.base_url)
            return self.base_url

    def stop(self) -> None:
        with self._lock:
            httpd = self._httpd
            th = self._thread
            self._httpd = None
            self._thread = None
            if self.config.port == 0:
                self.port = 0
                self.base_url = ""
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:
                pass
            try:
                httpd.server_close()
            except Exception:
                pass
        if th is not None and th.is_alive():
            th.join(timeout=2.0)

    def _handle_request_locked(
        self,
        *,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        json_body: Any,
        form_data: dict[str, list[str]],
    ) -> tuple[int, Any, dict[str, str]]:
        raise NotImplementedError
