"""Self-contained pure-ASGI client, grounded API constants, and local HTTP mock servers for v2.8 E2E tests."""

from __future__ import annotations

import asyncio
import base64
import codecs
import copy
import gzip
import json
import queue
import re
import struct
import sys
import threading
import time
import urllib.parse
import uuid
import zlib
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Self

# ======================================================================
# Grounded External API & Policy Constants
# ======================================================================

# All 57 official tag slugs from lenswebui/api_docs/recorded_future/lists-available-tags.md
RF_OFFICIAL_57_TAG_SLUGS: tuple[str, ...] = (
    "tier0",
    "tier1",
    "tier2",
    "tier3",
    "critical",
    "high",
    "medium",
    "low",
    "3rd_party",
    "4th_party",
    "availability",
    "business_continuity",
    "c_suite",
    "ceo",
    "cfo",
    "coo",
    "cloud",
    "confidentiality",
    "confidential_data",
    "confirmed",
    "critical_infrastructure",
    "customer_data",
    "cyber_vendor",
    "development",
    "dmz",
    "dora",
    "ecommerce",
    "eol",
    "eos",
    "false_negative",
    "false_positive",
    "financial",
    "finished_goods",
    "gdpr",
    "hipaa",
    "information_and_communication_technology",
    "integrity",
    "internal",
    "internet_facing",
    "iso_27001",
    "m_and_a",
    "monitoring",
    "most_critical_supplier",
    "network_connectivity",
    "no_patch_available",
    "pci_dss",
    "pii",
    "potential",
    "production",
    "protected_health_information",
    "raw_materials",
    "sox",
    "subsidiary",
    "temp_incident",
    "true_negative",
    "true_positive",
    "unpatched",
)

# All 21 official ListType enum values from lenswebui/api_docs/recorded_future/lists-create.md
RF_OFFICIAL_21_LIST_TYPES: tuple[str, ...] = (
    "entity",
    "source",
    "text",
    "custom",
    "ip",
    "domain",
    "tech_stack",
    "industry",
    "brand",
    "partner",
    "industry_peer",
    "location",
    "supplier",
    "vulnerability",
    "company",
    "hash",
    "operation",
    "attacker",
    "target",
    "method",
    "executive",
)

# All 16 official entity ID prefixes from lenswebui/api_docs/recorded_future/available-entity-types.md
RF_OFFICIAL_16_ENTITY_PREFIXES: tuple[str, ...] = (
    "asn:",
    "ext:aws:",
    "bin:",
    "bitcoin:",
    "email:",
    "hash:",
    "idn:",
    "ip:",
    "mitre:",
    "num:",
    "cc:",
    "tel:",
    "v:",
    "url:",
    "uuid:",
    "wmid:",
)

# SentinelOne Web UI Case-Only Lockdown forbidden actions & views
S1_FORBIDDEN_ACTIONS: tuple[str, ...] = (
    "disconnect",
    "connect",
    "disconnect_agent",
    "connect_agent",
    "initiate_scan",
    "abort_scan",
    "reboot_agent",
    "uninstall_agent",
    "decommission_agents",
    "kill",
    "quarantine",
    "remediate",
    "rollback",
    "mitigate_threat",
)

S1_FORBIDDEN_VIEWS: tuple[str, ...] = (
    "sites",
    "exclusions",
    "blocklist",
    "users",
)

# All 32 read-only AI tool names from soclens/agent_tools.py
READONLY_32_TOOLS: tuple[str, ...] = (
    # Splunk SPL (3)
    "splunk_search",
    "splunk_list_indexes",
    "splunk_list_saved_searches",
    # Splunk ES (7)
    "splunk_es_list_notables",
    "splunk_es_get_finding",
    "splunk_es_list_investigations",
    "splunk_es_list_risk_events",
    "splunk_es_lookup_asset",
    "splunk_es_lookup_identity",
    "splunk_es_query_threat_intel",
    # SentinelOne (7)
    "s1_list_threats",
    "s1_get_threat_timeline",
    "s1_list_cloud_alerts",
    "s1_list_agents",
    "s1_get_agent",
    "s1_list_activities",
    "s1_dv_query",
    # Recorded Future (8)
    "rf_search_alerts",
    "rf_get_alert",
    "rf_search_playbook_alerts",
    "rf_get_playbook_alert",
    "rf_lookup_ioc_or_cve",
    "rf_search_analyst_notes",
    "rf_soar_enrich",
    "rf_links_search",
    # Watchlists & OSINT (4)
    "rf_get_watchlists",
    "rf_get_watchlist_entities",
    "osint_enrich_target",
    "unified_research_target",
    # Local DB-First Tools (6)
    "local_search_alerts_history",
    "local_lookup_ioc_sightings",
    "local_search_soc_knowledge",
    "local_lookup_entity_graph",
    "local_propose_query_strategy",
    "local_expand_tool_result",
)
READONLY_35_TOOLS: tuple[str, ...] = READONLY_32_TOOLS


# ======================================================================
# Pure ASGI 3.0 Test Client & SSE Parser
# ======================================================================


def parse_sse_events(raw_text: str) -> list[dict[str, Any]]:
    """Parse ``text/event-stream`` payloads into structured event dictionaries."""
    events: list[dict[str, Any]] = []
    current: dict[str, Any] = {}
    data_lines: list[str] = []

    def _flush() -> None:
        nonlocal current, data_lines
        if not current and not data_lines:
            return
        raw_data = "\n".join(data_lines)
        parsed: Any = raw_data
        if raw_data:
            try:
                parsed = json.loads(raw_data)
            except ValueError:
                parsed = raw_data
        current["data"] = raw_data
        current["json"] = parsed
        events.append(current)
        current = {}
        data_lines = []

    for line in raw_text.splitlines():
        if not line.strip():
            _flush()
            continue
        if line.startswith(":"):
            continue
        if ":" in line:
            field_name, field_val = line.split(":", 1)
            val = field_val[1:] if field_val.startswith(" ") else field_val
        else:
            field_name, val = line, ""
        if field_name == "data":
            data_lines.append(val)
        elif field_name in {"event", "id", "retry"}:
            current[field_name] = val

    _flush()
    return events


class _CaseInsensitiveHeaders(Mapping[str, str]):
    """Case-insensitive HTTP header container preserving multi-value headers."""

    def __init__(
        self,
        raw_headers: Sequence[tuple[bytes, bytes]] | Sequence[tuple[str, str]],
    ) -> None:
        self._raw: list[tuple[str, str]] = []
        self._by_lower: dict[str, list[str]] = {}
        for k, v in raw_headers:
            ks = k.decode("latin-1") if isinstance(k, (bytes, bytearray)) else str(k)
            vs = v.decode("latin-1") if isinstance(v, (bytes, bytearray)) else str(v)
            self._raw.append((ks, vs))
            self._by_lower.setdefault(ks.lower(), []).append(vs)

    def get(self, key: str, default: Any = None) -> Any:  # type: ignore[override]
        vals = self._by_lower.get(key.lower())
        if not vals:
            return default
        return ", ".join(vals)

    def getlist(self, key: str) -> list[str]:
        return list(self._by_lower.get(key.lower(), []))

    def __getitem__(self, key: str) -> str:
        vals = self._by_lower.get(key.lower())
        if not vals:
            raise KeyError(key)
        return ", ".join(vals)

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and key.lower() in self._by_lower

    def __iter__(self) -> Iterator[str]:
        return iter(self._by_lower.keys())

    def __len__(self) -> int:
        return len(self._by_lower)

    def items(self) -> list[tuple[str, str]]:  # type: ignore[override]
        return [(k, ", ".join(vals)) for k, vals in self._by_lower.items()]


@dataclass
class ASGIWebResponse:
    """In-process ASGI HTTP response matching standard client response ergonomics."""

    status_code: int
    headers: _CaseInsensitiveHeaders
    content: bytes

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def json(self) -> Any:
        return json.loads(self.text)


class ASGIStreamResponse:
    """Incremental streaming response backed by a live in-process ASGI worker."""

    def __init__(
        self,
        *,
        status_code: int,
        headers: _CaseInsensitiveHeaders,
        chunk_queue: queue.Queue[tuple[str, Any]],
        close_cb: Callable[[], None],
        timeout: float = 10.0,
    ) -> None:
        self.status_code = status_code
        self.headers = headers
        self._queue = chunk_queue
        self._close_cb = close_cb
        self._timeout = float(timeout)
        self._exhausted = False
        self._collected: list[bytes] = []

    def iter_bytes(self) -> Iterator[bytes]:
        if self._exhausted:
            return
        try:
            while True:
                kind, payload = self._queue.get(timeout=self._timeout)
                if kind == "body":
                    chunk, more_body = payload
                    if chunk:
                        self._collected.append(chunk)
                        yield chunk
                    if not more_body:
                        self._exhausted = True
                        break
                elif kind == "done":
                    self._exhausted = True
                    if payload is not None:
                        raise payload
                    break
        except queue.Empty as exc:
            raise TimeoutError("Timed out waiting for ASGI stream chunk") from exc
        finally:
            self._close_cb()

    def iter_text(self) -> Iterator[str]:
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        for chunk in self.iter_bytes():
            text = decoder.decode(chunk, final=False)
            if text:
                yield text
        tail = decoder.decode(b"", final=True)
        if tail:
            yield tail

    def iter_lines(self) -> Iterator[str]:
        buf = ""
        for text_chunk in self.iter_text():
            buf += text_chunk
            while "\n" in buf:
                line, buf = buf.split("\n", 1)
                yield line.rstrip("\r")
        if buf:
            yield buf.rstrip("\r")

    def read(self) -> bytes:
        for _ in self.iter_bytes():
            pass
        return b"".join(self._collected)


class ASGIWebTestClient:
    """In-process pure-ASGI 3.0 HTTP/SSE test client (no ``httpx`` dependency)."""

    def __init__(self, app: Any, *, host: str = "127.0.0.1:8765") -> None:
        self.app = app
        self.host = host
        self.cookies: dict[str, str] = {}
        self.csrf_token: str | None = None
        if ":" in host and not host.startswith("["):
            srv_host, srv_port_str = host.rsplit(":", 1)
            try:
                srv_port = int(srv_port_str)
            except ValueError:
                srv_host, srv_port = host, 80
        else:
            srv_host, srv_port = host, 80
        self._server = (srv_host, srv_port)

    def close(self) -> None:
        """Clean up the underlying ASGI runtime state if present."""
        state = getattr(self.app, "state", None)
        runtime = getattr(state, "runtime", None) if state is not None else None
        cleanup = getattr(runtime, "cleanup", None) if runtime is not None else None
        if callable(cleanup):
            cleanup()

    def __enter__(self) -> ASGIWebTestClient:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _absorb_set_cookies(self, headers: _CaseInsensitiveHeaders) -> None:
        for raw_cookie in headers.getlist("set-cookie"):
            first_pair = raw_cookie.split(";", 1)[0].strip()
            if "=" not in first_pair:
                continue
            cname, cval = first_pair.split("=", 1)
            cname = cname.strip()
            cval = cval.strip()
            attrs = [part.strip().lower() for part in raw_cookie.split(";")[1:]]
            if "max-age=0" in attrs or cval == "":
                self.cookies.pop(cname, None)
            else:
                self.cookies[cname] = cval

    def _build_scope_and_body(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | Sequence[tuple[str, Any]] | None = None,
        json_body: Any = None,
        data: Any = None,
        headers: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        include_default_host: bool = True,
    ) -> tuple[dict[str, Any], bytes]:
        if json_body is not None and data is not None:
            raise ValueError("Cannot pass both 'json' and 'data' to ASGIWebTestClient")

        parsed = urllib.parse.urlsplit(path)
        req_path = urllib.parse.unquote(parsed.path or "/")
        raw_path = urllib.parse.quote(
            parsed.path or "/",
            safe="/%:@!$&'()*+,;=-._~",
            encoding="utf-8",
        ).encode("ascii")
        query_str = parsed.query
        if params is not None:
            extra_q = urllib.parse.urlencode(params, doseq=True)
            if extra_q:
                query_str = f"{query_str}&{extra_q}" if query_str else extra_q
        query_bytes = urllib.parse.quote(
            query_str,
            safe="=&+%:/?,;@$!~*'()-._",
            encoding="utf-8",
        ).encode("ascii")

        raw_headers: list[tuple[bytes, bytes]] = []
        seen_lower: set[str] = set()
        if headers is not None:
            items = list(headers.items()) if isinstance(headers, Mapping) else list(headers)
            for k, v in items:
                kl = str(k).lower()
                seen_lower.add(kl)
                raw_headers.append((kl.encode("latin-1"), str(v).encode("latin-1")))

        if include_default_host and "host" not in seen_lower:
            raw_headers.insert(0, (b"host", self.host.encode("latin-1")))

        if "cookie" not in seen_lower and self.cookies:
            cookie_hdr = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            raw_headers.append((b"cookie", cookie_hdr.encode("latin-1")))

        body_bytes = b""
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            if "content-type" not in seen_lower:
                raw_headers.append((b"content-type", b"application/json"))
        elif data is not None:
            if isinstance(data, (bytes, bytearray)):
                body_bytes = bytes(data)
            elif isinstance(data, str):
                body_bytes = data.encode("utf-8")
            elif isinstance(data, Mapping):
                body_bytes = urllib.parse.urlencode(data, doseq=True).encode("utf-8")
                if "content-type" not in seen_lower:
                    raw_headers.append((b"content-type", b"application/x-www-form-urlencoded"))
            else:
                body_bytes = bytes(data)

        if body_bytes and "content-length" not in seen_lower:
            raw_headers.append((b"content-length", str(len(body_bytes)).encode("ascii")))

        scope: dict[str, Any] = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1",
            "method": method.upper(),
            "scheme": "http",
            "path": req_path,
            "raw_path": raw_path,
            "query_string": query_bytes,
            "root_path": "",
            "headers": raw_headers,
            "client": ("127.0.0.1", 54321),
            "server": self._server,
        }
        return scope, body_bytes

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | Sequence[tuple[str, Any]] | None = None,
        json: Any = None,
        data: Any = None,
        headers: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        include_default_host: bool = True,
        timeout: float = 15.0,
    ) -> ASGIWebResponse:
        scope, body_bytes = self._build_scope_and_body(
            method,
            path,
            params=params,
            json_body=json,
            data=data,
            headers=headers,
            include_default_host=include_default_host,
        )
        result_box: dict[str, Any] = {}
        error_box: list[BaseException] = []

        async def _invoke() -> tuple[int, list[tuple[bytes, bytes]], bytes]:
            status_code = 500
            resp_headers: list[tuple[bytes, bytes]] = []
            chunks: list[bytes] = []
            req_sent = False
            done_event = asyncio.Event()

            async def receive() -> dict[str, Any]:
                nonlocal req_sent
                if not req_sent:
                    req_sent = True
                    return {"type": "http.request", "body": body_bytes, "more_body": False}
                await done_event.wait()
                return {"type": "http.disconnect"}

            async def send(message: Mapping[str, Any]) -> None:
                nonlocal status_code, resp_headers
                msg_type = message.get("type")
                if msg_type == "http.response.start":
                    status_code = int(message.get("status", 500))
                    resp_headers = [
                        (bytes(k), bytes(v)) for k, v in message.get("headers", [])
                    ]
                elif msg_type == "http.response.body":
                    chunk = bytes(message.get("body") or b"")
                    if chunk:
                        chunks.append(chunk)
                    if not bool(message.get("more_body", False)):
                        done_event.set()

            try:
                await asyncio.wait_for(self.app(scope, receive, send), timeout=timeout)
            finally:
                done_event.set()
            return status_code, resp_headers, b"".join(chunks)

        def _worker() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                status_code, resp_headers, body = loop.run_until_complete(_invoke())
                result_box["status"] = status_code
                result_box["headers"] = resp_headers
                result_box["body"] = body
            except BaseException as exc:  # noqa: BLE001
                error_box.append(exc)
            finally:
                loop.close()

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        thread.join(timeout=timeout + 2.0)
        if thread.is_alive():
            raise TimeoutError(
                f"ASGI request {method.upper()} {path} did not complete in {timeout}s"
            )
        if error_box:
            raise error_box[0]

        parsed_headers = _CaseInsensitiveHeaders(result_box["headers"])
        self._absorb_set_cookies(parsed_headers)
        return ASGIWebResponse(
            status_code=result_box["status"],
            headers=parsed_headers,
            content=result_box["body"],
        )

    @contextmanager
    def stream(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | Sequence[tuple[str, Any]] | None = None,
        json: Any = None,
        data: Any = None,
        headers: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        include_default_host: bool = True,
        timeout: float = 10.0,
    ) -> Iterator[ASGIStreamResponse]:
        scope, body_bytes = self._build_scope_and_body(
            method,
            path,
            params=params,
            json_body=json,
            data=data,
            headers=headers,
            include_default_host=include_default_host,
        )
        msg_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        loop_ready = threading.Event()
        state: dict[str, Any] = {
            "loop": None,
            "disconnect_event": None,
            "task": None,
            "closed": False,
        }

        def _worker() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            disconnect_event = asyncio.Event()
            state["loop"] = loop
            state["disconnect_event"] = disconnect_event
            loop_ready.set()

            req_sent = False

            async def receive() -> dict[str, Any]:
                nonlocal req_sent
                if not req_sent:
                    req_sent = True
                    return {"type": "http.request", "body": body_bytes, "more_body": False}
                await disconnect_event.wait()
                return {"type": "http.disconnect"}

            async def send(message: Mapping[str, Any]) -> None:
                msg_type = message.get("type")
                if msg_type == "http.response.start":
                    status_code = int(message.get("status", 500))
                    raw_hdrs = [(bytes(k), bytes(v)) for k, v in message.get("headers", [])]
                    msg_queue.put(("start", (status_code, raw_hdrs)))
                elif msg_type == "http.response.body":
                    chunk = bytes(message.get("body") or b"")
                    more = bool(message.get("more_body", False))
                    msg_queue.put(("body", (chunk, more)))
                    if not more:
                        disconnect_event.set()

            async def _runner() -> None:
                exc_to_report: BaseException | None = None
                try:
                    await self.app(scope, receive, send)
                except asyncio.CancelledError:
                    exc_to_report = None
                except BaseException as exc:  # noqa: BLE001
                    exc_to_report = exc
                finally:
                    msg_queue.put(("done", exc_to_report))

            task = loop.create_task(_runner())
            state["task"] = task
            try:
                loop.run_until_complete(task)
            finally:
                pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
                for t in pending:
                    t.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                loop.close()

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        loop_ready.wait(timeout=timeout)

        def _close_stream() -> None:
            if state["closed"]:
                return
            state["closed"] = True
            loop = state.get("loop")
            disconnect_event = state.get("disconnect_event")
            task = state.get("task")
            if loop is not None and not loop.is_closed():
                if disconnect_event is not None:
                    try:
                        loop.call_soon_threadsafe(disconnect_event.set)
                    except RuntimeError:
                        pass
                thread.join(timeout=0.5)
                if thread.is_alive() and task is not None:
                    try:
                        loop.call_soon_threadsafe(task.cancel)
                    except RuntimeError:
                        pass
            thread.join(timeout=2.0)

        try:
            kind, payload = msg_queue.get(timeout=timeout)
        except queue.Empty as exc:
            _close_stream()
            raise TimeoutError(f"Timed out waiting for ASGI response start on {path}") from exc

        if kind == "done":
            _close_stream()
            if payload is not None:
                raise payload
            raise RuntimeError(f"ASGI app exited before sending http.response.start for {path}")

        status_code, raw_hdrs = payload
        parsed_headers = _CaseInsensitiveHeaders(raw_hdrs)
        self._absorb_set_cookies(parsed_headers)
        stream_resp = ASGIStreamResponse(
            status_code=status_code,
            headers=parsed_headers,
            chunk_queue=msg_queue,
            close_cb=_close_stream,
            timeout=timeout,
        )
        try:
            yield stream_resp
        finally:
            _close_stream()

    def get(
        self,
        path: str,
        *,
        params: Mapping[str, Any] | Sequence[tuple[str, Any]] | None = None,
        headers: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        include_default_host: bool = True,
    ) -> ASGIWebResponse:
        return self.request(
            "GET",
            path,
            params=params,
            headers=headers,
            include_default_host=include_default_host,
        )

    def head(
        self,
        path: str,
        *,
        params: Mapping[str, Any] | Sequence[tuple[str, Any]] | None = None,
        headers: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        include_default_host: bool = True,
    ) -> ASGIWebResponse:
        return self.request(
            "HEAD",
            path,
            params=params,
            headers=headers,
            include_default_host=include_default_host,
        )

    def post(
        self,
        path: str,
        *,
        params: Mapping[str, Any] | Sequence[tuple[str, Any]] | None = None,
        json: Any = None,
        data: Any = None,
        headers: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        include_default_host: bool = True,
    ) -> ASGIWebResponse:
        return self.request(
            "POST",
            path,
            params=params,
            json=json,
            data=data,
            headers=headers,
            include_default_host=include_default_host,
        )

    def put(
        self,
        path: str,
        *,
        params: Mapping[str, Any] | Sequence[tuple[str, Any]] | None = None,
        json: Any = None,
        data: Any = None,
        headers: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        include_default_host: bool = True,
    ) -> ASGIWebResponse:
        return self.request(
            "PUT",
            path,
            params=params,
            json=json,
            data=data,
            headers=headers,
            include_default_host=include_default_host,
        )

    def patch(
        self,
        path: str,
        *,
        params: Mapping[str, Any] | Sequence[tuple[str, Any]] | None = None,
        json: Any = None,
        data: Any = None,
        headers: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        include_default_host: bool = True,
    ) -> ASGIWebResponse:
        return self.request(
            "PATCH",
            path,
            params=params,
            json=json,
            data=data,
            headers=headers,
            include_default_host=include_default_host,
        )

    def delete(
        self,
        path: str,
        *,
        params: Mapping[str, Any] | Sequence[tuple[str, Any]] | None = None,
        json: Any = None,
        data: Any = None,
        headers: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
        include_default_host: bool = True,
    ) -> ASGIWebResponse:
        return self.request(
            "DELETE",
            path,
            params=params,
            json=json,
            data=data,
            headers=headers,
            include_default_host=include_default_host,
        )


def exchange_web_auth(
    client: Any,
    bootstrap_token: str,
    *,
    origin: str | None = None,
) -> dict[str, str]:
    """Exchange a bootstrap token for ``soclens_session`` cookie + ``X-SOCLens-Token`` CSRF header."""
    headers: dict[str, str] = {}
    if origin:
        headers["Origin"] = origin
    resp = client.post(
        "/api/auth/exchange",
        json={"token": bootstrap_token},
        headers=headers,
    )
    assert resp.status_code == 200, f"Auth exchange failed ({resp.status_code}): {resp.text}"
    body = resp.json()
    csrf = str(body.get("csrf_token") or body.get("token") or "").strip()
    assert csrf, f"Expected csrf_token in auth exchange payload: {body!r}"
    if hasattr(client, "csrf_token"):
        client.csrf_token = csrf
    return {"X-SOCLens-Token": csrf}


# ======================================================================
# Local Loopback ThreadingHTTPServer Base & Helpers
# ======================================================================


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _header_ci(headers: Mapping[str, str], name: str) -> str:
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return v
    return ""


def _make_1x1_png() -> bytes:
    """Return minimal valid 1x1 RGBA PNG bytes."""
    sig = b"\x89PNG\r\n\x1a\n"

    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 6, 0, 0, 0)
    idat = zlib.compress(b"\x00\x20\x60\xd0\xff")
    return sig + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


class _QuietThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that suppresses benign client-disconnect tracebacks."""

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, BrokenPipeError, ConnectionAbortedError)):
            return
        super().handle_error(request, client_address)


@dataclass
class _FaultSpec:
    path_prefix: str
    status_code: int
    body: Any = None
    headers: dict[str, str] = field(default_factory=dict)
    method: str | None = None
    delay_seconds: float = 0.0
    remaining: int | None = 1


class _BaseHTTPMockServer:
    """Thread-safe local loopback HTTP mock server with wire recording & fault injection."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.requests_log: list[dict[str, Any]] = []
        self._fault_queue: list[_FaultSpec] = []
        self._persistent_faults: list[_FaultSpec] = []
        self.state: dict[str, Any] = {}
        self._reset_state_locked()

        server_ref = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _handle(self, method: str) -> None:
                server_ref._dispatch(self, method)

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

            def do_PUT(self) -> None:
                self._handle("PUT")

            def do_PATCH(self) -> None:
                self._handle("PATCH")

            def do_DELETE(self) -> None:
                self._handle("DELETE")

            def do_HEAD(self) -> None:
                self._handle("HEAD")

            def do_OPTIONS(self) -> None:
                self._handle("OPTIONS")

        self._httpd = _QuietThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port: int = int(self._httpd.server_address[1])
        self.base_url: str = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.005},
            daemon=True,
        )
        self._thread.start()

    def _reset_state_locked(self) -> None:
        self.state = {}

    def close(self) -> None:
        self._httpd.shutdown()
        self._thread.join(timeout=5.0)
        self._httpd.server_close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def reset(self) -> None:
        with self._lock:
            self.requests_log.clear()
            self._fault_queue.clear()
            self._persistent_faults.clear()
            self._reset_state_locked()

    def requests_for(
        self,
        path_prefix: str = "",
        *,
        method: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return deep copies of recorded wire requests matching optional prefix & method."""
        target_method = method.upper() if method else None
        with self._lock:
            out: list[dict[str, Any]] = []
            for req in self.requests_log:
                if path_prefix and not str(req.get("path", "")).startswith(path_prefix):
                    continue
                if target_method and req.get("method") != target_method:
                    continue
                out.append(copy.deepcopy(req))
            return out

    def queue_fault(
        self,
        path_prefix: str,
        status_code: int,
        body: Any = None,
        headers: dict[str, str] | None = None,
        method: str | None = None,
        delay_seconds: float = 0.0,
        count: int = 1,
    ) -> None:
        with self._lock:
            self._fault_queue.append(
                _FaultSpec(
                    path_prefix=path_prefix,
                    status_code=status_code,
                    body=body,
                    headers=dict(headers or {}),
                    method=method.upper() if method else None,
                    delay_seconds=float(delay_seconds),
                    remaining=max(1, int(count)),
                )
            )

    def set_fault(
        self,
        path_prefix: str,
        status_code: int,
        body: Any = None,
        headers: dict[str, str] | None = None,
        method: str | None = None,
        delay_seconds: float = 0.0,
    ) -> None:
        with self._lock:
            self._persistent_faults.append(
                _FaultSpec(
                    path_prefix=path_prefix,
                    status_code=status_code,
                    body=body,
                    headers=dict(headers or {}),
                    method=method.upper() if method else None,
                    delay_seconds=float(delay_seconds),
                    remaining=None,
                )
            )

    def clear_faults(self) -> None:
        with self._lock:
            self._fault_queue.clear()
            self._persistent_faults.clear()

    def _pop_fault_locked(self, method: str, path: str) -> _FaultSpec | None:
        for idx, spec in enumerate(self._fault_queue):
            if path.startswith(spec.path_prefix) and (
                spec.method is None or spec.method == method
            ):
                if spec.remaining is not None:
                    spec.remaining -= 1
                    if spec.remaining <= 0:
                        self._fault_queue.pop(idx)
                return spec
        for spec in self._persistent_faults:
            if path.startswith(spec.path_prefix) and (
                spec.method is None or spec.method == method
            ):
                return spec
        return None

    def _default_fault_body(self, path: str, status_code: int) -> Any:
        return {"error": f"HTTP {status_code}", "path": path}

    def _send_raw(
        self,
        handler: BaseHTTPRequestHandler,
        status_code: int,
        raw_bytes: bytes,
        content_type: str,
        extra_headers: Mapping[str, str] | None = None,
        *,
        is_head: bool = False,
    ) -> None:
        handler.send_response(status_code)
        handler.send_header("Content-Type", content_type)
        handler.send_header("Content-Length", str(len(raw_bytes)))
        handler.send_header("Connection", "close")
        for k, v in (extra_headers or {}).items():
            safe_k = str(k).replace("\n", "").replace("\r", "")
            safe_v = str(v).replace("\n", "").replace("\r", "")
            handler.send_header(safe_k, safe_v)
        handler.end_headers()
        if not is_head and raw_bytes:
            handler.wfile.write(raw_bytes)

    def _send_json(
        self,
        handler: BaseHTTPRequestHandler,
        status_code: int,
        payload: Any,
        extra_headers: Mapping[str, str] | None = None,
        *,
        is_head: bool = False,
    ) -> None:
        if payload is None:
            raw = b""
        else:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_raw(
            handler,
            status_code,
            raw,
            "application/json",
            extra_headers,
            is_head=is_head,
        )

    def _dispatch(self, handler: BaseHTTPRequestHandler, method: str) -> None:
        parsed = urllib.parse.urlsplit(handler.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        headers_dict = {k: v for k, v in handler.headers.items()}
        content_len = int(_header_ci(headers_dict, "Content-Length") or "0")
        raw_body = handler.rfile.read(content_len) if content_len > 0 else b""
        body_text = raw_body.decode("utf-8", errors="replace")

        parsed_json: Any = None
        form_data: dict[str, list[str]] = {}
        ctype = _header_ci(headers_dict, "Content-Type").lower()
        if raw_body:
            if "application/x-www-form-urlencoded" in ctype:
                form_data = urllib.parse.parse_qs(body_text, keep_blank_values=True)
            else:
                try:
                    parsed_json = json.loads(body_text)
                except ValueError:
                    if "=" in body_text and not body_text.lstrip().startswith(("{", "[")):
                        form_data = urllib.parse.parse_qs(body_text, keep_blank_values=True)

        recorded_body: Any
        if parsed_json is not None:
            recorded_body = copy.deepcopy(parsed_json)
        elif form_data:
            recorded_body = copy.deepcopy(form_data)
        else:
            recorded_body = body_text

        with self._lock:
            self.requests_log.append(
                {
                    "method": method,
                    "path": path,
                    "query": copy.deepcopy(query),
                    "query_raw": parsed.query,
                    "headers": dict(headers_dict),
                    "body": recorded_body,
                    "raw_body": body_text,
                    "json": copy.deepcopy(parsed_json),
                    "form": copy.deepcopy(form_data),
                }
            )
            fault = self._pop_fault_locked(method, path)

        if fault is not None:
            if fault.delay_seconds > 0:
                time.sleep(fault.delay_seconds)
            if isinstance(fault.body, (bytes, bytearray)):
                self._send_raw(
                    handler,
                    fault.status_code,
                    bytes(fault.body),
                    _header_ci(fault.headers, "Content-Type") or "application/octet-stream",
                    fault.headers,
                    is_head=(method == "HEAD"),
                )
            elif isinstance(fault.body, str):
                self._send_raw(
                    handler,
                    fault.status_code,
                    fault.body.encode("utf-8"),
                    _header_ci(fault.headers, "Content-Type") or "text/plain; charset=utf-8",
                    fault.headers,
                    is_head=(method == "HEAD"),
                )
            else:
                payload = (
                    fault.body
                    if fault.body is not None
                    else self._default_fault_body(path, fault.status_code)
                )
                self._send_json(
                    handler,
                    fault.status_code,
                    payload,
                    fault.headers,
                    is_head=(method == "HEAD"),
                )
            return

        self._handle_request(
            handler,
            method=method,
            path=path,
            query=query,
            headers=headers_dict,
            json_body=parsed_json,
            form_data=form_data,
        )

    def _handle_request(
        self,
        handler: BaseHTTPRequestHandler,
        *,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        json_body: Any,
        form_data: dict[str, list[str]],
    ) -> None:
        with self._lock:
            status_code, payload, resp_headers = self._route_locked(
                method=method,
                path=path,
                query=query,
                headers=headers,
                json_body=json_body,
                form_data=form_data,
            )
        if isinstance(payload, (bytes, bytearray)):
            ctype = resp_headers.pop("Content-Type", "application/octet-stream")
            self._send_raw(
                handler,
                status_code,
                bytes(payload),
                ctype,
                resp_headers,
                is_head=(method == "HEAD"),
            )
            return
        self._send_json(
            handler,
            status_code,
            payload,
            resp_headers,
            is_head=(method == "HEAD"),
        )

    def _route_locked(
        self,
        *,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        json_body: Any,
        form_data: dict[str, list[str]],
    ) -> tuple[int, Any, dict[str, str]]:
        return 404, {"error": f"No route for {method} {path}"}, {}


# ======================================================================
# 1. Recorded Future HTTP Mock Server
# ======================================================================


def _rf_error(status_code: int, message: str, reason: str) -> dict[str, Any]:
    return {
        "message": message,
        "status_code": status_code,
        "reason": reason,
        "trace_id": str(uuid.uuid4()),
    }


def _resolve_rf_entity(entity_obj: Mapping[str, Any]) -> tuple[str, str, str]:
    raw_id = entity_obj.get("id")
    if isinstance(raw_id, str) and raw_id.strip():
        eid = raw_id.strip()
        prefix = eid.split(":", 1)[0].lower() if ":" in eid else ""
        default_type = {
            "hash": "Hash",
            "idn": "InternetDomainName",
            "ip": "IpAddress",
            "asn": "ASNumber",
            "email": "EmailAddress",
            "url": "URL",
            "mitre": "MitreAttackIdentifier",
        }.get(prefix, "Entity")
        etype = str(entity_obj.get("type") or default_type)
        ename = str(entity_obj.get("name") or (eid.split(":", 1)[1] if ":" in eid else eid))
        return eid, etype, ename

    etype = str(entity_obj.get("type") or "Entity")
    ename = str(entity_obj.get("name") or "")
    prefix_map = {
        "Hash": "hash",
        "InternetDomainName": "idn",
        "IpAddress": "ip",
        "ASNumber": "asn",
        "EmailAddress": "email",
        "URL": "url",
        "MitreAttackIdentifier": "mitre",
    }
    prefix = prefix_map.get(etype, etype.lower())
    eid = ename if ename.startswith(f"{prefix}:") else f"{prefix}:{ename}"
    return eid, etype, ename


class MockRFHTTPServer(_BaseHTTPMockServer):
    """Stateful Recorded Future Core/Lists/Playbook/Alerts/Cases/V2/SOAR mock server."""

    def __init__(self, valid_tokens: Iterable[str] | None = None) -> None:
        self.valid_tokens: set[str] = (
            set(valid_tokens) if valid_tokens is not None else {"test-rf-token"}
        )
        super().__init__()

    def _reset_state_locked(self) -> None:
        now = _now_iso()
        self.state = {
            "id_counter": 100,
            "lists": {
                "report:wl-entity-1": {
                    "info": {
                        "id": "report:wl-entity-1",
                        "name": "SOC Priority Indicators",
                        "type": "entity",
                        "created": now,
                        "updated": now,
                        "owner_id": "uhash:owner1",
                        "owner_name": "SOCLens Admin",
                        "organisation_id": "uhash:org1",
                        "organisation_name": "SOCLens Org",
                    },
                    "entities": {
                        "ip:198.51.100.42": {
                            "entity": {
                                "id": "ip:198.51.100.42",
                                "name": "198.51.100.42",
                                "type": "IpAddress",
                            },
                            "context": {"annotation": "C2 server from triage"},
                            "added": now,
                            "status": "ready",
                        }
                    },
                    "tags_by_entity": {},
                    "text_entries": [],
                },
                "report:wl-company-1": {
                    "info": {
                        "id": "report:wl-company-1",
                        "name": "Third-Party Vendors",
                        "type": "company",
                        "created": now,
                        "updated": now,
                        "owner_id": "uhash:owner1",
                        "owner_name": "SOCLens Admin",
                        "organisation_id": "uhash:org1",
                        "organisation_name": "SOCLens Org",
                    },
                    "entities": {
                        "comp:AcmeVendor": {
                            "entity": {
                                "id": "comp:AcmeVendor",
                                "name": "Acme Vendor Corp",
                                "type": "Company",
                            },
                            "context": {"annotation": "Tier-1 supplier"},
                            "added": now,
                            "status": "ready",
                        }
                    },
                    "tags_by_entity": {"comp:AcmeVendor": ["tier1", "3rd_party"]},
                    "text_entries": [],
                },
                "report:wl-brand-1": {
                    "info": {
                        "id": "report:wl-brand-1",
                        "name": "Protected Brand Logos",
                        "type": "brand",
                        "created": now,
                        "updated": now,
                        "owner_id": "uhash:owner1",
                        "owner_name": "SOCLens Admin",
                        "organisation_id": "uhash:org1",
                        "organisation_name": "SOCLens Org",
                    },
                    "entities": {
                        "hash:" + ("a" * 64): {
                            "entity": {
                                "id": "hash:" + ("a" * 64),
                                "name": "a" * 64,
                                "type": "Hash",
                            },
                            "context": {"annotation": "Primary logo"},
                            "added": now,
                            "status": "ready",
                        }
                    },
                    "tags_by_entity": {},
                    "text_entries": [],
                },
                "report:wl-text-1": {
                    "info": {
                        "id": "report:wl-text-1",
                        "name": "Brand Keywords",
                        "type": "text",
                        "created": now,
                        "updated": now,
                        "owner_id": "uhash:owner1",
                        "owner_name": "SOCLens Admin",
                        "organisation_id": "uhash:org1",
                        "organisation_name": "SOCLens Org",
                    },
                    "entities": {},
                    "tags_by_entity": {},
                    "text_entries": ["soclens-portal", "acme-corp-login"],
                },
            },
            "entity_matches": [
                {"id": "comp:AcmeVendor", "name": "Acme Vendor Corp", "type": "Company"},
                {"id": "Yzaz0L", "name": "AsyncRAT", "type": "Malware"},
                {"id": "v:CVE-2024-1234", "name": "CVE-2024-1234", "type": "CyberVulnerability"},
                {"id": "idn:evil.example.test", "name": "evil.example.test", "type": "InternetDomainName"},
                {"id": "ip:198.51.100.42", "name": "198.51.100.42", "type": "IpAddress"},
            ],
            "playbook_alerts": {
                "task:pb-dom-001": {
                    "playbook_alert_id": "task:pb-dom-001",
                    "category": "domain_abuse",
                    "priority": "High",
                    "status": "New",
                    "assignee": "unassigned",
                    "title": "Lookalike Domain soclens-auth.example.test",
                    "created": now,
                    "updated": now,
                    "panel_status": {
                        "status": "New",
                        "priority": "High",
                        "entity_name": "soclens-auth.example.test",
                    },
                    "panel_evidence_summary": {"targets": ["soclens-auth.example.test"]},
                    "images": {"img-dom-1": _make_1x1_png()},
                }
            },
            "alerts_v3": [
                {
                    "id": "rf-alert-v3-1",
                    "title": "High Risk C2 IP Detected",
                    "statusInPortal": "New",
                    "assignee": None,
                    "triggered": now,
                    "rule": {"id": "rule-1", "name": "Watched IP Activity"},
                    "hits": [
                        {
                            "id": "hit-1",
                            "entity": {
                                "id": "ip:198.51.100.42",
                                "name": "198.51.100.42",
                                "type": "IpAddress",
                            },
                        }
                    ],
                }
            ],
            "cases": {
                "case-rf-1": {
                    "id": "case-rf-1",
                    "title": "Suspected Phishing Infrastructure",
                    "name": "Suspected Phishing Infrastructure",
                    "status": "Open",
                    "priority": "High",
                    "description": "Initial case from RF workflow",
                    "assignee": "soc_analyst",
                    "created": now,
                }
            },
            "v2_entities": {
                ("ip", "198.51.100.42"): {
                    "entity": {"id": "ip:198.51.100.42", "name": "198.51.100.42", "type": "IpAddress"},
                    "risk": {"score": 89, "level": 4, "riskString": "4/5"},
                },
                ("domain", "evil.example.test"): {
                    "entity": {"id": "idn:evil.example.test", "name": "evil.example.test", "type": "InternetDomainName"},
                    "risk": {"score": 76, "level": 3, "riskString": "3/5"},
                },
            },
            "v2_risklists": {
                "ip": "Name,Risk,RiskString,EvidenceDetails\n198.51.100.42,89,4/5,{}\n",
                "domain": "Name,Risk,RiskString,EvidenceDetails\nevil.example.test,76,3/5,{}\n",
                "hash": "Name,Risk,RiskString,EvidenceDetails\n" + ("a" * 64) + ",90,5/5,{}\n",
                "url": "Name,Risk,RiskString,EvidenceDetails\nhttps://evil.example.test/payload,82,4/5,{}\n",
                "vulnerability": "Name,Risk,RiskString,EvidenceDetails\nCVE-2024-1234,91,5/5,{}\n",
            },
            "soar_triage_contexts": {
                "malware": {"name": "malware", "threshold": 65},
                "phishing": {"name": "phishing", "threshold": 60},
                "c2": {"name": "c2", "threshold": 70},
            },
        }

    def _parse_soar_iocs_locked(
        self, json_body: Any
    ) -> tuple[dict[str, list[str]] | None, tuple[int, Any, dict[str, str]] | None]:
        if not isinstance(json_body, dict):
            return None, (
                400,
                _rf_error(400, "At least one IOC must be provided", "Bad Request"),
                {},
            )
        cleaned: dict[str, list[str]] = {}
        total = 0
        for ioc_type, values in json_body.items():
            if not isinstance(values, list):
                continue
            vals = [str(v) for v in values if str(v).strip()]
            if vals:
                cleaned[str(ioc_type)] = vals
                total += len(vals)
        if total == 0:
            return None, (
                400,
                _rf_error(400, "At least one IOC must be provided", "Bad Request"),
                {},
            )
        if total > 1000:
            return None, (
                400,
                _rf_error(400, "At most 1000 IOCs allowed per request", "Bad Request"),
                {},
            )
        return cleaned, None

    def _score_soar_ioc(
        self, ioc_type: str, val: str
    ) -> tuple[int, int, str, list[dict[str, Any]]]:
        low = val.lower()
        if (
            "evil" in low
            or "198.51.100" in val
            or "phish" in low
            or low.startswith("aaaa")
        ):
            return (
                78,
                3,
                "Suspicious",
                [
                    {
                        "rule": "Recent Threat Sighting",
                        "criticality": 3,
                        "evidenceString": f"Observed malicious {ioc_type}: {val}",
                    }
                ],
            )
        return 10, 1, "Unusual", []

    def _route_locked(
        self,
        *,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        json_body: Any,
        form_data: dict[str, list[str]],
    ) -> tuple[int, Any, dict[str, str]]:
        token = _header_ci(headers, "X-RFToken")
        auth = _header_ci(headers, "Authorization")
        if not token and auth.startswith("Bearer "):
            token = auth[7:].strip()
        if not token or (self.valid_tokens and token not in self.valid_tokens):
            return 401, _rf_error(401, "Missing or invalid X-RFToken", "Unauthorized"), {}

        # --- Lists API ---
        if path == "/list/search" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            req_type = body.get("type")
            req_name = str(body.get("name") or "").strip().lower()
            limit = max(1, min(int(body.get("limit") or 100), 100))
            out: list[dict[str, Any]] = []
            for lst in self.state["lists"].values():
                info = lst["info"]
                if req_type and info.get("type") != req_type:
                    continue
                if req_name and req_name not in str(info.get("name") or "").lower():
                    continue
                out.append(copy.deepcopy(info))
            return 200, out[:limit], {}

        if path == "/list/create" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            name = str(body.get("name") or "").strip()
            ltype = str(body.get("type") or "").strip()
            if not name:
                return 400, _rf_error(400, "List name is required", "Bad Request"), {}
            if ltype not in RF_OFFICIAL_21_LIST_TYPES:
                return 400, _rf_error(400, f"Invalid ListType: {ltype}", "Bad Request"), {}
            self.state["id_counter"] += 1
            lid = f"report:wl-{self.state['id_counter']}"
            now = _now_iso()
            info = {
                "id": lid,
                "name": name,
                "type": ltype,
                "created": now,
                "updated": now,
                "owner_id": "uhash:owner1",
                "owner_name": "SOCLens Admin",
                "organisation_id": "uhash:org1",
                "organisation_name": "SOCLens Org",
            }
            self.state["lists"][lid] = {
                "info": info,
                "entities": {},
                "tags_by_entity": {},
                "text_entries": [],
            }
            return 200, copy.deepcopy(info), {}

        if path.startswith("/list/"):
            rest = path[len("/list/") :]
            parts = rest.split("/", 1)
            if len(parts) == 2:
                lid = urllib.parse.unquote(parts[0])
                sub = parts[1]
                list_obj = self.state["lists"].get(lid)
                if list_obj is None:
                    return 404, _rf_error(404, f"List not found for id: {lid}", "Not Found"), {}
                ltype = list_obj["info"]["type"]

                if sub == "info" and method == "GET":
                    return 200, copy.deepcopy(list_obj["info"]), {}

                if sub == "status" and method == "GET":
                    size = (
                        len(list_obj["text_entries"])
                        if ltype == "text"
                        else len(list_obj["entities"])
                    )
                    return 200, {"size": size, "status": "ready"}, {}

                if sub == "entities" and method == "GET":
                    return 200, copy.deepcopy(list(list_obj["entities"].values())), {}

                if sub in ("entitiesWithTags", "entities-with-tags") and method == "GET":
                    tagged_items: list[dict[str, Any]] = []
                    for eid, entry in list_obj["entities"].items():
                        item = copy.deepcopy(entry)
                        raw_tags = (
                            list_obj["tags_by_entity"].get(eid, [])
                            if ltype == "company"
                            else []
                        )
                        item["tags"] = [
                            {"id": f"enum:EntityListTag:{t}", "name": t} for t in raw_tags
                        ]
                        item.setdefault("status", "ready")
                        tagged_items.append(item)
                    return 200, tagged_items, {}

                if sub in ("textEntries", "text-entries") and method == "GET":
                    return 200, list(list_obj["text_entries"]), {}

                if sub == "entity/add" and method == "POST":
                    if ltype == "text":
                        return 400, _rf_error(400, "Text lists do not support entity/add", "Bad Request"), {}
                    body = json_body if isinstance(json_body, dict) else {}
                    ent = body.get("entity")
                    if not isinstance(ent, dict):
                        return 400, _rf_error(400, "Missing entity object", "Bad Request"), {}
                    eid, etype, ename = _resolve_rf_entity(ent)
                    if ltype == "brand" and not (
                        eid.lower().startswith("hash:") or etype.lower() == "hash"
                    ):
                        return 400, _rf_error(400, "Brand lists support Hash entities only", "Bad Request"), {}
                    ctx = body.get("context") if isinstance(body.get("context"), dict) else {}
                    existing = list_obj["entities"].get(eid)
                    if existing is None:
                        list_obj["entities"][eid] = {
                            "entity": {"id": eid, "name": ename, "type": etype},
                            "context": copy.deepcopy(ctx),
                            "added": _now_iso(),
                            "status": "ready",
                        }
                        list_obj["info"]["updated"] = _now_iso()
                        return 200, {"result": "added"}, {}
                    if body.get("context") is not None and existing.get("context") != ctx:
                        existing["context"] = copy.deepcopy(ctx)
                        list_obj["info"]["updated"] = _now_iso()
                        return 200, {"result": "updated"}, {}
                    return 200, {"result": "unchanged"}, {}

                if sub == "entity/remove" and method == "POST":
                    if ltype == "text":
                        return 400, _rf_error(400, "Text lists do not support entity/remove", "Bad Request"), {}
                    body = json_body if isinstance(json_body, dict) else {}
                    ent = body.get("entity")
                    if not isinstance(ent, dict):
                        return 400, _rf_error(400, "Missing entity object", "Bad Request"), {}
                    eid, _, _ = _resolve_rf_entity(ent)
                    if eid in list_obj["entities"]:
                        del list_obj["entities"][eid]
                        list_obj["tags_by_entity"].pop(eid, None)
                        list_obj["info"]["updated"] = _now_iso()
                        return 200, {"result": "removed"}, {}
                    return 200, {"result": "unchanged"}, {}

                if sub == "entity/tags":
                    if method != "POST":
                        return 405, _rf_error(405, "Use POST for /entity/tags", "Method Not Allowed"), {}
                    if ltype != "company":
                        return (
                            403,
                            _rf_error(403, "Tag updates are not enabled for this list type", "Forbidden"),
                            {},
                        )
                    body = json_body if isinstance(json_body, dict) else {}
                    ent = body.get("entity")
                    tags = body.get("tags")
                    if not isinstance(ent, dict) or not isinstance(tags, list):
                        return 400, _rf_error(400, "entity and tags list are required", "Bad Request"), {}
                    if len(tags) > 9:
                        return 400, _rf_error(400, "At most 9 tags allowed per entity", "Bad Request"), {}
                    invalid_slugs = [t for t in tags if str(t) not in RF_OFFICIAL_57_TAG_SLUGS]
                    if invalid_slugs:
                        return 400, _rf_error(400, f"Invalid tag slugs: {invalid_slugs}", "Bad Request"), {}
                    eid, _, _ = _resolve_rf_entity(ent)
                    if eid not in list_obj["entities"]:
                        return 404, _rf_error(404, f"Entity {eid} not in list", "Not Found"), {}
                    norm_tags = [str(t) for t in tags]
                    prev = list(list_obj["tags_by_entity"].get(eid, []))
                    if prev == norm_tags:
                        return (
                            200,
                            {
                                "entity_id": eid,
                                "operation": {
                                    "status": "tags_unchanged",
                                    "current_tags": prev,
                                    "message": "Tags are already set to the requested values",
                                },
                            },
                            {},
                        )
                    now_ts = _now_iso()
                    list_obj["tags_by_entity"][eid] = norm_tags
                    list_obj["info"]["updated"] = now_ts
                    tags_added = [t for t in norm_tags if t not in prev]
                    tags_removed = [t for t in prev if t not in norm_tags]
                    return (
                        200,
                        {
                            "entity_id": eid,
                            "operation": {
                                "status": "tags_updated",
                                "tags_before": prev,
                                "tags_after": norm_tags,
                                "tags_added": tags_added,
                                "tags_removed": tags_removed,
                                "updated": now_ts,
                            },
                        },
                        {},
                    )

        # --- Entity Match ---
        if path == "/entity-match/match" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            name_q = str(body.get("name") or "").strip().lower()
            if not name_q:
                return 400, _rf_error(400, "Missing required 'name'", "Bad Request"), {}
            types_q = body.get("type")
            limit = max(1, min(int(body.get("limit") or 10), 100))
            matched = [
                copy.deepcopy(item)
                for item in self.state["entity_matches"]
                if (types_q is None or item["type"] in types_q)
                and name_q in item["name"].lower()
            ]
            return 200, matched[:limit], {}

        if path.startswith("/entity-match/entity/") and method == "GET":
            eid = urllib.parse.unquote(path[len("/entity-match/entity/") :].rstrip("/"))
            for item in self.state["entity_matches"]:
                if item["id"] == eid:
                    return 200, copy.deepcopy(item), {}
            return 404, _rf_error(404, f"Entity {eid} not found", "Not Found"), {}

        # --- Playbook Alerts ---
        if path == "/playbook-alert/search" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            cats = set(body.get("category") or [])
            alerts = [
                {
                    "playbook_alert_id": a["playbook_alert_id"],
                    "category": a["category"],
                    "priority": a["priority"],
                    "status": a["status"],
                    "assignee": a["assignee"],
                    "title": a["title"],
                }
                for a in self.state["playbook_alerts"].values()
                if not cats or a["category"] in cats
            ]
            return (
                200,
                {
                    "data": alerts,
                    "counts": {"returned": len(alerts), "total": len(alerts)},
                    "status": {"status_code": "Ok", "status_message": "Success"},
                },
                {},
            )

        if path.startswith("/playbook-alert/common/"):
            aid = urllib.parse.unquote(path[len("/playbook-alert/common/") :])
            alert = self.state["playbook_alerts"].get(aid)
            if alert is None:
                return 404, _rf_error(404, f"Playbook alert {aid} not found", "Not Found"), {}
            if method == "GET":
                detail = {k: v for k, v in alert.items() if k != "images"}
                return 200, {"data": detail, "status": {"status_code": "Ok", "status_message": "Success"}}, {}
            if method == "PUT":
                body = json_body if isinstance(json_body, dict) else {}
                if "category" in body:
                    return 400, _rf_error(400, "Unknown field 'category' on common update", "Bad Request"), {}
                for key in ("status", "priority", "assignee", "log_entry", "reopen"):
                    if key in body:
                        alert[key] = body[key]
                alert["updated"] = _now_iso()
                detail = {k: v for k, v in alert.items() if k != "images"}
                return 200, {"data": detail, "status": {"status_code": "Ok", "status_message": "Success"}}, {}

        if path.startswith("/playbook-alert/"):
            parts = [urllib.parse.unquote(p) for p in path[len("/playbook-alert/") :].split("/")]
            if len(parts) == 4 and parts[2] == "image" and method == "GET":
                cat, aid, _, img_id = parts
                alert = self.state["playbook_alerts"].get(aid)
                if alert is None or alert["category"] != cat:
                    return 404, _rf_error(404, "Playbook alert not found", "Not Found"), {}
                img_bytes = alert.get("images", {}).get(img_id) or _make_1x1_png()
                return 200, img_bytes, {"Content-Type": "image/png"}
            if len(parts) == 2 and method in ("GET", "POST"):
                cat, aid = parts
                alert = self.state["playbook_alerts"].get(aid)
                if alert is None or alert["category"] != cat:
                    return 404, _rf_error(404, "Playbook alert not found", "Not Found"), {}
                detail = {k: v for k, v in alert.items() if k != "images"}
                return 200, {"data": detail, "status": {"status_code": "Ok", "status_message": "Success"}}, {}

        # --- Classic Alerts v3 / v2 ---
        if path == "/alert/v3" and method == "GET":
            all_alerts = copy.deepcopy(self.state["alerts_v3"])
            return (
                200,
                {
                    "data": {"results": all_alerts},
                    "counts": {"returned": len(all_alerts), "total": len(all_alerts)},
                },
                {},
            )

        if path == "/alert/v3/hits" and method == "GET":
            raw_ids = (query.get("ids") or [""])[0]
            hit_ids = [h.strip() for h in raw_ids.split(",") if h.strip()]
            hits = [{"id": hid, "alert_id": "rf-alert-v3-1"} for hid in hit_ids]
            return 200, {"data": {"results": hits, "hits": hits}}, {}

        if path.startswith("/alert/v3/image/") and method == "GET":
            return 200, _make_1x1_png(), {"Content-Type": "image/png"}

        if path.startswith("/alert/v3/") and method == "GET":
            aid = urllib.parse.unquote(path[len("/alert/v3/") :])
            for alert in self.state["alerts_v3"]:
                if alert["id"] == aid:
                    return 200, {"data": copy.deepcopy(alert)}, {}
            return 404, _rf_error(404, f"Alert {aid} not found", "Not Found"), {}

        if path == "/alert/v2/update" and method == "POST":
            if not isinstance(json_body, list):
                return 400, _rf_error(400, "Expected JSON list", "Bad Request"), {}
            success: list[str] = []
            errors: list[dict[str, Any]] = []
            by_id = {a["id"]: a for a in self.state["alerts_v3"]}
            for item in json_body:
                if not isinstance(item, dict) or not item.get("id"):
                    errors.append({"error": "Missing alert id"})
                    continue
                aid = str(item["id"])
                target = by_id.get(aid)
                if target is None:
                    errors.append({"id": aid, "error": "Alert not found"})
                    continue
                for k in ("statusInPortal", "assignee", "note"):
                    if k in item:
                        target[k] = item[k]
                success.append(aid)
            return 200, {"success": success, "error": errors}, {}

        # --- Cases API ---
        if path == "/case/search" and method == "POST":
            cases_list = copy.deepcopy(list(self.state["cases"].values()))
            return (
                200,
                {
                    "data": cases_list,
                    "total_count": len(cases_list),
                    "status": {"status_code": "Ok", "status_message": "Success"},
                },
                {},
            )

        if path == "/case/lookup" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            ids = [str(x) for x in (body.get("ids") or [])]
            found = [copy.deepcopy(self.state["cases"][cid]) for cid in ids if cid in self.state["cases"]]
            return 200, {"data": found, "status": {"status_code": "Ok"}}, {}

        if path == "/case/create" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            title = str(body.get("title") or body.get("name") or "").strip()
            if not title:
                return 400, _rf_error(400, "Case title required", "Bad Request"), {}
            self.state["id_counter"] += 1
            cid = f"case-rf-{self.state['id_counter']}"
            case_obj = {
                "id": cid,
                "title": title,
                "name": title,
                "status": body.get("status", "Open"),
                "priority": body.get("priority", "Medium"),
                "description": body.get("description", ""),
                "assignee": body.get("assignee", ""),
                "created": _now_iso(),
            }
            self.state["cases"][cid] = case_obj
            return 200, copy.deepcopy(case_obj), {}

        if path == "/case/update" and method in ("PUT", "POST"):
            body = json_body if isinstance(json_body, dict) else {}
            cid = str(body.get("id") or "").strip()
            case_obj = self.state["cases"].get(cid)
            if case_obj is None:
                return 404, _rf_error(404, f"Case {cid} not found", "Not Found"), {}
            for k in ("status", "priority", "title", "name", "description", "assignee"):
                if k in body:
                    case_obj[k] = body[k]
            return 200, copy.deepcopy(case_obj), {}

        # --- Connect API v2 ---
        if path.startswith("/v2/") and method in ("GET", "HEAD"):
            parts = [
                urllib.parse.unquote(p)
                for p in path[len("/v2/") :].rstrip("/").split("/")
                if p
            ]
            if len(parts) == 2:
                etype, action_or_id = parts
                if action_or_id == "fields":
                    return 200, {"data": {"fields": ["entity", "risk", "timestamps"]}}, {}
                if action_or_id == "risklist":
                    if etype not in self.state["v2_risklists"]:
                        return (
                            400,
                            _rf_error(400, f"Unsupported risklist type: {etype}", "Bad Request"),
                            {},
                        )
                    fmt = (query.get("format") or ["csv/splunk"])[0].lower()
                    use_gzip = (query.get("gzip") or ["false"])[0].lower() == "true"
                    rl_headers = {
                        "ETag": f'"{etype}-risklist-v1"',
                        "Last-Modified": "Wed, 28 Nov 2026 00:00:00 GMT",
                    }
                    sample_values = {
                        "ip": "198.51.100.42",
                        "domain": "evil.example.test",
                        "hash": "a" * 64,
                        "url": "https://evil.example.test/payload",
                        "vulnerability": "CVE-2024-1234",
                    }
                    if "json" in fmt:
                        sample_val = sample_values[etype]
                        stix_bundle = {
                            "type": "bundle",
                            "id": f"bundle--{etype}-risklist-v1",
                            "objects": [
                                {
                                    "type": "indicator",
                                    "spec_version": "2.1",
                                    "id": f"indicator--{etype}-1",
                                    "name": sample_val,
                                    "pattern_type": "stix",
                                    "pattern": f"[{etype}:value = '{sample_val}']",
                                }
                            ],
                        }
                        if use_gzip:
                            gz_bytes = gzip.compress(
                                json.dumps(stix_bundle).encode("utf-8")
                            )
                            return (
                                200,
                                gz_bytes,
                                {
                                    "Content-Type": "application/gzip",
                                    **rl_headers,
                                },
                            )
                        return 200, stix_bundle, rl_headers
                    csv_bytes = self.state["v2_risklists"][etype].encode("utf-8")
                    if use_gzip:
                        return (
                            200,
                            gzip.compress(csv_bytes),
                            {
                                "Content-Type": "application/gzip",
                                **rl_headers,
                            },
                        )
                    return (
                        200,
                        csv_bytes,
                        {"Content-Type": "text/csv; charset=utf-8", **rl_headers},
                    )
                if action_or_id == "riskrules":
                    return 200, {"data": {"results": [{"name": "recentC2", "criticality": 3}]}}, {}
                if action_or_id == "search":
                    results = [
                        copy.deepcopy(v)
                        for (kt, _), v in self.state["v2_entities"].items()
                        if kt == etype
                    ]
                    return 200, {"data": {"results": results}}, {}
                clean_id = action_or_id.split(":", 1)[1] if ":" in action_or_id else action_or_id
                entry = self.state["v2_entities"].get((etype, clean_id)) or {
                    "entity": {"id": f"{etype}:{clean_id}", "name": clean_id, "type": etype},
                    "risk": {"score": 45, "level": 2, "riskString": "2/5"},
                }
                return 200, {"data": copy.deepcopy(entry)}, {}
            if len(parts) == 3 and parts[0] == "company" and parts[1] == "by_domain":
                dom = parts[2]
                return 200, {"data": {"entity": {"id": f"comp:{dom}", "name": dom, "type": "Company"}}}, {}

        # --- SOAR v3 ---
        if path == "/soar/v3/enrichment" and method == "POST":
            cleaned_iocs, err_resp = self._parse_soar_iocs_locked(json_body)
            if err_resp is not None:
                return err_resp
            assert cleaned_iocs is not None
            results: list[dict[str, Any]] = []
            for ioc_type, values in cleaned_iocs.items():
                for val in values:
                    score, level, crit, evidence = self._score_soar_ioc(ioc_type, val)
                    results.append(
                        {
                            "entity": {"id": f"{ioc_type}:{val}", "name": val, "type": ioc_type},
                            "risk": {
                                "score": score,
                                "level": level,
                                "criticalityLabel": crit,
                                "rule": {"evidence": evidence},
                            },
                        }
                    )
            return 200, {"data": {"results": results}}, {}

        if path == "/soar/v3/triage/contexts" and method == "GET":
            return (
                200,
                {"contexts": copy.deepcopy(list(self.state["soar_triage_contexts"].values()))},
                {},
            )

        if path.startswith("/soar/v3/triage/contexts/") and method == "POST":
            ctx = urllib.parse.unquote(path[len("/soar/v3/triage/contexts/") :].rstrip("/"))
            ctx_cfg = self.state["soar_triage_contexts"].get(ctx)
            if ctx_cfg is None:
                return (
                    404,
                    _rf_error(404, f"Unknown SOAR triage context: {ctx}", "Not Found"),
                    {},
                )
            cleaned_iocs, err_resp = self._parse_soar_iocs_locked(json_body)
            if err_resp is not None:
                return err_resp
            assert cleaned_iocs is not None
            threshold = int(ctx_cfg.get("threshold", 60))
            raw_thresh = (query.get("threshold") or [""])[0].strip()
            if raw_thresh:
                try:
                    threshold = int(raw_thresh)
                except ValueError:
                    return (
                        400,
                        _rf_error(400, f"Invalid threshold: {raw_thresh}", "Bad Request"),
                        {},
                    )
            triage_results: list[dict[str, Any]] = []
            for ioc_type, values in cleaned_iocs.items():
                for val in values:
                    score, level, crit, evidence = self._score_soar_ioc(ioc_type, val)
                    triage_results.append(
                        {
                            "entity": {"id": f"{ioc_type}:{val}", "name": val, "type": ioc_type},
                            "verdict": score >= threshold,
                            "score": score,
                            "level": level,
                            "context": ctx,
                            "risk": {
                                "score": score,
                                "level": level,
                                "criticalityLabel": crit,
                                "rule": {"evidence": evidence},
                            },
                        }
                    )
            return (
                200,
                {"data": {"context": ctx, "threshold": threshold, "results": triage_results}},
                {},
            )

        # --- Links / Analyst Notes / Detection Rules ---
        if path == "/links/search" and method == "POST":
            return 200, {"data": []}, {}
        if path == "/analyst-note/search" and method == "POST":
            return 200, {"data": []}, {}
        if path == "/detection-rule/search" and method == "POST":
            return 200, {"count": 0, "total_count": 0, "result": []}, {}

        return 404, _rf_error(404, f"Unknown RF endpoint: {method} {path}", "Not Found"), {}


# ======================================================================
# 2. Splunk Core & Splunk ES 8.5–8.8 HTTP Mock Server
# ======================================================================


class MockSplunkHTTPServer(_BaseHTTPMockServer):
    """Stateful local Splunk Core + Splunk ES 8.5–8.8 Mission Control v2 mock server."""

    def __init__(
        self,
        *,
        valid_tokens: Iterable[str] | None = None,
        valid_basic_users: dict[str, str] | None = None,
        mc_v2_enabled: bool = True,
    ) -> None:
        self.valid_tokens: set[str] = (
            set(valid_tokens) if valid_tokens is not None else {"test-splunk-token"}
        )
        self.valid_basic_users: dict[str, str] = (
            dict(valid_basic_users)
            if valid_basic_users is not None
            else {"soc_analyst": "test-splunk-password"}
        )
        self._init_mc_v2_enabled = mc_v2_enabled
        super().__init__()

    def _reset_state_locked(self) -> None:
        now = _now_iso()
        self.state = {
            "mc_v2_enabled": self._init_mc_v2_enabled,
            "incident_review_404_fallback": False,
            "session_keys": {"test-splunk-session-key"},
            "job_counter": 0,
            "id_counter": 0,
            "jobs": {},
            "findings": [
                {
                    "event_id": "es-fnd-001",
                    "finding_id": "es-fnd-001@@notable@@1001",
                    "_time": now,
                    "create_time": now,
                    "update_time": now,
                    "rule_title": "Suspicious PowerShell Encoded Command",
                    "rule_name": "Suspicious PowerShell Encoded Command",
                    "rule_description": "Encoded PowerShell execution detected on wkstn-01",
                    "security_domain": "endpoint",
                    "risk_object": "wkstn-01.example.test",
                    "risk_object_type": "system",
                    "risk_score": "85",
                    "urgency": "high",
                    "status": "1",
                    "status_label": "New",
                    "status_name": "New",
                    "owner": "unassigned",
                    "disposition": "disposition:6",
                    "disposition_label": "Undetermined",
                    "tenant_id": "TENANT_ALPHA",
                    "orig_sid": "1700000001.1",
                    "orig_rid": "0",
                }
            ],
            "investigations": [
                {
                    "investigation_guid": "inv-001",
                    "investigation_id": "inv-001",
                    "name": "Active C2 Investigation",
                    "description": "Correlated outbound beacon activity",
                    "urgency": "high",
                    "status": "2",
                    "status_label": "In Progress",
                    "owner": "soc_analyst",
                    "disposition": "disposition:1",
                    "disposition_label": "True Positive - Suspicious Activity",
                    "tenant_id": "TENANT_ALPHA",
                    "create_time": now,
                    "update_time": now,
                }
            ],
            "notes": {},
            "history": {},
            "saved_searches": [
                {
                    "name": "Access - Brute Force Attempts - Rule",
                    "acl": {"app": "SplunkEnterpriseSecuritySuite"},
                    "content": {
                        "search": "| tstats summariesonly=t count from datamodel=Authentication by Authentication.src | where count > 10",
                        "description": "Detects repeated failed authentication attempts.",
                        "disabled": False,
                        "is_scheduled": True,
                        "cron_schedule": "*/5 * * * *",
                        "dispatch.earliest_time": "-15m@m",
                        "dispatch.latest_time": "-5m@m",
                        "action.correlationsearch.enabled": "1",
                        "action.correlationsearch.label": "Brute Force Attempts",
                        "action.correlationsearch.annotations": json.dumps(
                            {"mitre_attack": ["T1110"]}
                        ),
                        "action.notable": "1",
                        "action.notable.param.security_domain": "access",
                        "action.notable.param.severity": "high",
                        "action.risk": "0",
                    },
                }
            ],
            "detection_history": {
                "Access - Brute Force Attempts - Rule": [
                    {
                        "name": "run-1",
                        "content": {
                            "dispatch_time": now,
                            "run_time": 1.25,
                            "result_count": 3,
                            "status": "success",
                        },
                    }
                ]
            },
            "incident_review_settings": {
                "require_comment": False,
                "comment_minimum_length": 0,
            },
            "incident_review_statuses": [
                {"status": "1", "label": "New", "end": "0"},
                {"status": "2", "label": "In Progress", "end": "0"},
                {"status": "3", "label": "Pending", "end": "0"},
                {"status": "4", "label": "Resolved", "end": "1"},
                {"status": "5", "label": "Closed", "end": "1"},
            ],
            "incident_review_dispositions": [
                {"id": "disposition:1", "label": "True Positive - Suspicious Activity"},
                {"id": "disposition:2", "label": "Benign Positive - Suspicious But Expected"},
                {"id": "disposition:3", "label": "False Positive - Incorrect Analytic Logic"},
                {"id": "disposition:4", "label": "False Positive - Inaccurate Data"},
                {"id": "disposition:5", "label": "Other"},
                {"id": "disposition:6", "label": "Undetermined"},
            ],
            "event_attributes": [
                {"field": "tenant_id", "label": "Tenant ID"},
                {"field": "src", "label": "Source IP"},
            ],
            "table_attributes": [
                {"field": "tenant_id", "label": "Tenant ID"},
            ],
        }

    def _build_incident_review_entries_locked(self) -> list[dict[str, Any]]:
        settings = self.state.get("incident_review_settings") or {}
        entries: list[dict[str, Any]] = [
            {
                "name": "incident_review",
                "content": {
                    "event_attributes": json.dumps(self.state["event_attributes"]),
                    "table_attributes": json.dumps(self.state["table_attributes"]),
                    "require_comment": bool(settings.get("require_comment", False)),
                    "comment_minimum_length": int(
                        settings.get("comment_minimum_length", 0) or 0
                    ),
                },
            }
        ]
        for st in self.state.get("incident_review_statuses", []):
            code = str(st.get("status") or "").strip()
            if not code:
                continue
            st_content: dict[str, Any] = {
                "label": st.get("label", code),
                "end": st.get("end", "0"),
                "disabled": st.get("disabled", False),
                "description": st.get("description", ""),
                "is_closed": st.get(
                    "is_closed", str(st.get("end", "0")).lower() in ("1", "true")
                ),
                "require_owner": st.get("require_owner", False),
                "require_comment": st.get("require_comment", False),
            }
            if "enabled" in st:
                st_content["enabled"] = st["enabled"]
            entries.append({"name": f"status={code}", "content": st_content})
        for disp in self.state.get("incident_review_dispositions", []):
            raw_id = str(disp.get("id") or "").strip()
            if not raw_id:
                continue
            stanza_name = (
                raw_id
                if raw_id.lower().startswith(("disposition:", "disposition="))
                else f"disposition:{raw_id}"
            )
            disp_content: dict[str, Any] = {
                "label": disp.get("label", stanza_name),
                "description": disp.get("description", ""),
                "disabled": disp.get("disabled", False),
                "default": disp.get("default", stanza_name == "disposition:6"),
            }
            if "enabled" in disp:
                disp_content["enabled"] = disp["enabled"]
            entries.append({"name": stanza_name, "content": disp_content})
        return entries

    def set_mc_v2_enabled(self, enabled: bool) -> None:
        with self._lock:
            self.state["mc_v2_enabled"] = bool(enabled)

    def set_incident_review_404_fallback(self, enabled: bool) -> None:
        with self._lock:
            self.state["incident_review_404_fallback"] = bool(enabled)

    def _check_auth_locked(self, headers: Mapping[str, str]) -> str | None:
        auth = _header_ci(headers, "Authorization")
        if auth.startswith("Bearer "):
            tok = auth[7:].strip()
            if tok in self.valid_tokens:
                return "soc_analyst"
            return None
        if auth.startswith("Splunk "):
            sk = auth[7:].strip()
            if sk in self.state["session_keys"]:
                return "soc_analyst"
            return None
        if auth.startswith("Basic "):
            try:
                decoded = base64.b64decode(auth[6:].strip(), validate=True).decode("utf-8")
                if ":" in decoded:
                    user, pwd = decoded.split(":", 1)
                    if self.valid_basic_users.get(user) == pwd:
                        return user
            except Exception:
                return None
        return None

    def _find_record_locked(self, record_id: str) -> dict[str, Any] | None:
        target = record_id.strip()
        for fnd in self.state["findings"]:
            if fnd.get("event_id") == target or fnd.get("finding_id") == target:
                return fnd
        for inv in self.state["investigations"]:
            if inv.get("investigation_guid") == target or inv.get("investigation_id") == target:
                return inv
        return None

    def _route_locked(
        self,
        *,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        json_body: Any,
        form_data: dict[str, list[str]],
    ) -> tuple[int, Any, dict[str, str]]:
        # Auth login does not require pre-auth
        if path == "/services/auth/login" and method == "POST":
            user = (form_data.get("username") or [""])[0]
            pwd = (form_data.get("password") or [""])[0]
            if user and self.valid_basic_users.get(user) == pwd:
                sk = f"sk-{uuid.uuid4().hex[:12]}"
                self.state["session_keys"].add(sk)
                return 200, {"sessionKey": sk}, {}
            return 401, {"messages": [{"type": "ERROR", "text": "Login failed"}]}, {}

        auth_user = self._check_auth_locked(headers)
        if auth_user is None:
            return 401, {"messages": [{"type": "ERROR", "text": "Unauthorized"}]}, {}

        mc_prefix = "/servicesNS/nobody/missioncontrol/public/v2"
        if path.startswith(mc_prefix):
            if not self.state["mc_v2_enabled"]:
                return 404, {"code": "MC_0404", "message": "MC v2 disabled (7.x mode)"}, {}
            sub = path[len(mc_prefix) :]
            return self._route_mc_v2_locked(
                method=method,
                subpath=sub,
                query=query,
                json_body=json_body,
                auth_user=auth_user,
            )

        if path == "/services/server/info" and method == "GET":
            ver = "10.6.2.5" if self.state["mc_v2_enabled"] else "7.3.0"
            return 200, {"entry": [{"name": "server-info", "content": {"version": ver}}]}, {}

        if path == "/services/authentication/currentcontext" and method == "GET":
            return 200, {"entry": [{"name": "currentcontext", "content": {"username": auth_user}}]}, {}

        if path == "/services/authentication/users" and method == "GET":
            return (
                200,
                {
                    "entry": [
                        {
                            "name": "soc_analyst",
                            "content": {"realname": "SOC Analyst", "roles": ["ess_analyst"]},
                        }
                    ]
                },
                {},
            )

        if path == "/services/data/indexes" and method == "GET":
            return (
                200,
                {
                    "entry": [
                        {"name": "notable", "content": {"totalEventCount": len(self.state["findings"])}},
                        {"name": "risk", "content": {"totalEventCount": 12}},
                    ]
                },
                {},
            )

        if path == "/services/notable_update" and method == "POST":
            uids = [u.strip() for u in (form_data.get("ruleUIDs") or []) if u.strip()]
            updated = 0
            for uid in uids:
                rec = self._find_record_locked(uid)
                if rec is None:
                    continue
                updated += 1
                if form_data.get("status"):
                    new_status = str(form_data["status"][0]).strip()
                    rec["status"] = new_status
                    rec["status_label"] = next(
                        (
                            str(st.get("label") or new_status)
                            for st in self.state["incident_review_statuses"]
                            if str(st.get("status")) == new_status
                        ),
                        new_status,
                    )
                if form_data.get("urgency"):
                    rec["urgency"] = form_data["urgency"][0]
                if form_data.get("newOwner"):
                    rec["owner"] = form_data["newOwner"][0]
                if form_data.get("disposition"):
                    rec["disposition"] = form_data["disposition"][0]
                rec["update_time"] = _now_iso()
                if form_data.get("comment"):
                    self.state["notes"].setdefault(uid, []).append(
                        {
                            "id": f"note-{len(self.state['notes'].get(uid, [])) + 1}",
                            "content": form_data["comment"][0],
                            "author": {"username": auth_user},
                            "create_time": _now_iso(),
                        }
                    )
            return 200, {"success": True, "message": f"Updated {updated}", "ruleUIDs": uids}, {}

        if path.startswith("/services/search/jobs/"):
            rest = path[len("/services/search/jobs/") :]
            parts = rest.split("/")
            sid = urllib.parse.unquote(parts[0])
            job = self.state["jobs"].get(sid)
            if job is None:
                return 404, {"messages": [{"type": "ERROR", "text": f"Unknown sid: {sid}"}]}, {}
            if len(parts) == 1 and method == "GET":
                return (
                    200,
                    {
                        "entry": [
                            {
                                "content": {
                                    "isDone": True,
                                    "dispatchState": "DONE",
                                    "resultCount": len(job["results"]),
                                    "eventCount": len(job["results"]),
                                    "runDuration": 0.05,
                                    "messages": [],
                                }
                            }
                        ]
                    },
                    {},
                )
            if len(parts) == 2 and parts[1] == "results" and method == "GET":
                rows = job["results"]
                fields = [{"name": k} for k in (rows[0].keys() if rows else [])]
                return 200, {"fields": fields, "results": copy.deepcopy(rows)}, {}
            if len(parts) == 2 and parts[1] == "control" and method == "POST":
                return 200, {"messages": [{"type": "INFO", "text": "Control applied"}]}, {}

        if path == "/services/search/jobs" and method == "POST":
            return self._create_search_job_locked(form_data, app="search")

        if path.startswith("/servicesNS/"):
            parts = path[len("/servicesNS/") :].split("/")
            if len(parts) >= 4:
                app = parts[1]
                section = "/".join(parts[2:])

                if section == "search/jobs" and method == "POST":
                    return self._create_search_job_locked(form_data, app=app)

                if section == "configs/conf-incident_review" and method == "GET":
                    if self.state["incident_review_404_fallback"]:
                        return 404, {"messages": [{"type": "ERROR", "text": "incident_review not found"}]}, {}
                    return 200, {"entry": self._build_incident_review_entries_locked()}, {}

                if section.startswith("configs/conf-incident_review/") and method == "GET":
                    if self.state["incident_review_404_fallback"]:
                        return 404, {"messages": [{"type": "ERROR", "text": "incident_review not found"}]}, {}
                    stanza = urllib.parse.unquote(section.split("/", 2)[-1])
                    matched = [
                        e for e in self._build_incident_review_entries_locked() if e["name"] == stanza
                    ]
                    if not matched:
                        return 404, {"messages": [{"type": "ERROR", "text": f"Stanza {stanza} not found"}]}, {}
                    return 200, {"entry": matched}, {}

                if section == "configs/conf-log_review" and method == "GET":
                    return 200, {"entry": self._build_incident_review_entries_locked()}, {}

                if section.startswith("configs/conf-log_review/") and method == "GET":
                    stanza = urllib.parse.unquote(section.split("/", 2)[-1])
                    matched = [
                        e for e in self._build_incident_review_entries_locked() if e["name"] == stanza
                    ]
                    if not matched:
                        return 404, {"messages": [{"type": "ERROR", "text": f"Stanza {stanza} not found"}]}, {}
                    return 200, {"entry": matched}, {}

                # saved/searches — strictly reject PUT so tests can verify POST-only!
                if parts[2] == "saved" and parts[3] == "searches":
                    if method == "PUT":
                        return (
                            405,
                            {
                                "messages": [
                                    {
                                        "type": "ERROR",
                                        "text": "PUT is forbidden on Splunk saved/searches; use POST.",
                                    }
                                ]
                            },
                            {},
                        )
                    if len(parts) == 4:
                        if method == "GET":
                            entries = copy.deepcopy(self.state["saved_searches"])
                            if app not in ("-", ""):
                                filtered = [
                                    e for e in entries if e.get("acl", {}).get("app") == app
                                ]
                                if filtered:
                                    entries = filtered
                            return 200, {"entry": entries}, {}
                        if method == "POST":
                            name = str((form_data.get("name") or [""])[0]).strip()
                            if not name:
                                return (
                                    400,
                                    {
                                        "messages": [
                                            {
                                                "type": "ERROR",
                                                "text": "The parameter 'name' is required.",
                                            }
                                        ]
                                    },
                                    {},
                                )
                            target_app = app if app != "-" else "SplunkEnterpriseSecuritySuite"
                            if any(
                                e.get("name") == name
                                and (
                                    app in ("-", "")
                                    or e.get("acl", {}).get("app") == target_app
                                )
                                for e in self.state["saved_searches"]
                            ):
                                return (
                                    409,
                                    {
                                        "messages": [
                                            {
                                                "type": "ERROR",
                                                "text": f"An object with name={name} already exists.",
                                            }
                                        ]
                                    },
                                    {},
                                )
                            search_spl = (form_data.get("search") or [""])[0]
                            content: dict[str, Any] = {
                                k: v[0] if len(v) == 1 else v
                                for k, v in form_data.items()
                                if k != "name"
                            }
                            content.setdefault("search", search_spl)
                            content.setdefault("disabled", False)
                            entry = {
                                "name": name,
                                "acl": {"app": target_app},
                                "content": content,
                            }
                            self.state["saved_searches"].append(entry)
                            return 201, {"entry": [copy.deepcopy(entry)]}, {}

                    if len(parts) == 5:
                        name = urllib.parse.unquote(parts[4])
                        entry = next(
                            (e for e in self.state["saved_searches"] if e["name"] == name),
                            None,
                        )
                        if entry is None:
                            return 404, {"messages": [{"type": "ERROR", "text": f"Unknown search: {name}"}]}, {}
                        if method == "GET":
                            return 200, {"entry": [copy.deepcopy(entry)]}, {}
                        if method == "POST":
                            for k, v in form_data.items():
                                val = v[0] if len(v) == 1 else v
                                if k == "disabled":
                                    entry["content"]["disabled"] = str(val).strip().lower() in ("1", "true", "yes")
                                elif k == "is_scheduled":
                                    entry["content"]["is_scheduled"] = str(val).strip().lower() in ("1", "true", "yes")
                                else:
                                    entry["content"][k] = val
                            return 200, {"entry": [copy.deepcopy(entry)]}, {}

                    if len(parts) == 6:
                        name = urllib.parse.unquote(parts[4])
                        sub_op = parts[5]
                        entry = next(
                            (e for e in self.state["saved_searches"] if e["name"] == name),
                            None,
                        )
                        if entry is None:
                            return 404, {"messages": [{"type": "ERROR", "text": f"Unknown search: {name}"}]}, {}
                        if sub_op == "dispatch" and method == "POST":
                            spl = str(entry.get("content", {}).get("search") or "")
                            return self._create_search_job_locked({"search": [spl]}, app=app)
                        if sub_op == "enable" and method == "POST":
                            entry["content"]["disabled"] = False
                            return 200, {"entry": [copy.deepcopy(entry)]}, {}
                        if sub_op == "disable" and method == "POST":
                            entry["content"]["disabled"] = True
                            return 200, {"entry": [copy.deepcopy(entry)]}, {}
                        if sub_op == "history" and method == "GET":
                            hist = self.state["detection_history"].get(name, [])
                            return 200, {"entry": copy.deepcopy(hist)}, {}

                if (
                    parts[0] == "nobody"
                    and app == "DA-ESS-ThreatIntelligence"
                    and len(parts) == 6
                    and parts[2] == "storage"
                    and parts[3] == "collections"
                ):
                    col = parts[5]
                    if method == "GET":
                        return 200, [{"ip": "198.51.100.42", "description": "Mock TI", "_key": f"{col}-1"}], {}
                    if method == "POST":
                        return 201, {"_key": f"{col}-new"}, {}

                if section in ("admin/alert_actions", "alerts/alert_actions") and method == "GET":
                    return 200, {"entry": [{"name": "notable", "content": {"label": "Notable"}}]}, {}

        return 404, {"messages": [{"type": "ERROR", "text": f"Unknown Splunk endpoint: {method} {path}"}]}, {}

    def _create_search_job_locked(
        self,
        form_data: Mapping[str, list[str]],
        *,
        app: str,
    ) -> tuple[int, Any, dict[str, str]]:
        self.state["job_counter"] += 1
        sid = f"1700000000.{self.state['job_counter']}"
        spl = (form_data.get("search") or [""])[0]
        lower = spl.lower()
        if "notable" in lower:
            results = copy.deepcopy(self.state["findings"])
        elif "index=risk" in lower:
            results = [{"risk_object": "wkstn-01.example.test", "risk_score": 85, "_time": _now_iso()}]
        else:
            results = [{"_time": _now_iso(), "host": "wkstn-01.example.test", "count": "1"}]
        self.state["jobs"][sid] = {"sid": sid, "app": app, "search": spl, "results": results}
        return 201, {"sid": sid}, {}

    def _route_mc_v2_locked(
        self,
        *,
        method: str,
        subpath: str,
        query: dict[str, list[str]],
        json_body: Any,
        auth_user: str,
    ) -> tuple[int, Any, dict[str, str]]:
        if subpath == "/findings" and method == "GET":
            items = copy.deepcopy(self.state["findings"])
            return 200, {"items": items, "offset": 0, "limit": 100, "total": len(items)}, {}

        if subpath == "/investigations" and method == "GET":
            items = copy.deepcopy(self.state["investigations"])
            return 200, {"items": items, "offset": 0, "limit": 100, "total": len(items)}, {}

        if subpath == "/investigations/bulk_update" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            rids = [str(r) for r in (body.get("record_ids") or []) if str(r).strip()]
            updated_results: list[dict[str, Any]] = []
            for rid in rids:
                rec = self._find_record_locked(rid)
                if rec is None:
                    continue
                for k in ("status", "urgency", "owner", "disposition", "sensitivity", "queue_id"):
                    if k in body:
                        rec[k] = body[k]
                if "status" in body:
                    rec["status_label"] = str(body["status"])
                rec["update_time"] = _now_iso()
                updated_results.append({"id": rid, "status": "updated"})
            return 200, {"results": updated_results}, {}

        m_notes = re.match(r"^/investigations/([^/]+)/notes$", subpath)
        if m_notes:
            rec_id = urllib.parse.unquote(m_notes.group(1))
            if method == "GET":
                notes = list(self.state["notes"].get(rec_id, []))
                return 200, {"items": copy.deepcopy(notes), "offset": 0, "limit": 50, "total": len(notes)}, {}
            if method == "POST":
                body = json_body if isinstance(json_body, dict) else {}
                content = str(body.get("content") or "").strip()
                if not content:
                    return 400, {"code": "MC_0100", "message": "content is required"}, {}
                self.state["id_counter"] += 1
                note = {
                    "id": f"note-{self.state['id_counter']}",
                    "title": str(body.get("title") or "Analyst Note"),
                    "content": content,
                    "author": {"username": auth_user},
                    "create_time": _now_iso(),
                    "update_time": _now_iso(),
                }
                self.state["notes"].setdefault(rec_id, []).append(note)
                return 201, copy.deepcopy(note), {}

        m_hist = re.match(r"^/investigations/([^/]+)/history$", subpath)
        if m_hist and method == "GET":
            rec_id = urllib.parse.unquote(m_hist.group(1))
            items = list(self.state["history"].get(rec_id, []))
            return 200, {"items": items, "offset": 0, "limit": 100, "total": len(items)}, {}

        m_inv = re.match(r"^/investigations/([^/]+)$", subpath)
        if m_inv and method == "POST":
            rec_id = urllib.parse.unquote(m_inv.group(1))
            rec = self._find_record_locked(rec_id)
            if rec is None:
                return 404, {"code": "MC_0404", "message": f"Not found: {rec_id}"}, {}
            body = json_body if isinstance(json_body, dict) else {}
            for k in ("status", "urgency", "owner", "disposition", "name", "description"):
                if k in body:
                    rec[k] = body[k]
            return 200, {"investigation_guid": rec_id}, {}

        if subpath == "/queues" and method == "GET":
            return 200, {"queues": [{"id": "queue-default", "title": "Default SOC Queue"}]}, {}

        if subpath.startswith("/findings/") and method == "GET":
            fid = urllib.parse.unquote(subpath[len("/findings/") :])
            rec = self._find_record_locked(fid)
            if rec is None:
                return 404, {"code": "MC_0404", "message": f"Finding not found: {fid}"}, {}
            return 200, copy.deepcopy(rec), {}

        return 404, {"code": "MC_0404", "message": f"Not found: {method} {subpath}"}, {}


# ======================================================================
# 3. SentinelOne Management API v2.1 HTTP Mock Server
# ======================================================================


class MockS1HTTPServer(_BaseHTTPMockServer):
    """Stateful local SentinelOne v2.1 mock server tracking all wire calls."""

    def __init__(self, valid_tokens: Iterable[str] | None = None) -> None:
        self.valid_tokens: set[str] = (
            set(valid_tokens) if valid_tokens is not None else {"test-s1-token"}
        )
        super().__init__()

    def _reset_state_locked(self) -> None:
        now = _now_iso()
        self.state = {
            "threats": [
                {
                    "id": "s1-thr-001",
                    "threatInfo": {
                        "threatName": "Trojan.Generic.Mock",
                        "sha1": "a" * 40,
                        "sha256": "b" * 64,
                        "filePath": "C:\\Users\\Public\\payload.exe",
                        "classification": "Malware",
                        "confidenceLevel": "malicious",
                        "analystVerdict": "undefined",
                        "incidentStatus": "unresolved",
                        "mitigationStatus": "not_mitigated",
                        "createdAt": now,
                        "updatedAt": now,
                    },
                    "agentRealtimeInfo": {
                        "agentId": "s1-agt-001",
                        "agentComputerName": "wkstn-01.example.test",
                        "agentOsType": "windows",
                        "siteId": "site-1001",
                        "siteName": "MDR-ALPHA",
                        "accountId": "acc-1",
                    },
                    "agentDetectionInfo": {
                        "siteId": "site-1001",
                        "siteName": "MDR-ALPHA",
                        "accountId": "acc-1",
                    },
                }
            ],
            "cloud_alerts": [
                {
                    "id": "s1-cld-001",
                    "alertInfo": {
                        "alertId": "s1-cld-001",
                        "analystVerdict": "UNDEFINED",
                        "incidentStatus": "UNRESOLVED",
                        "createdAt": now,
                        "reportedAt": now,
                    },
                    "ruleInfo": {
                        "name": "Suspicious Cloud IAM Enumeration",
                        "severity": "High",
                    },
                    "agentDetectionInfo": {
                        "name": "wkstn-01.example.test",
                        "osType": "windows",
                        "siteId": "site-1001",
                        "siteName": "MDR-ALPHA",
                        "accountId": "acc-1",
                    },
                }
            ],
            "agents": [
                {
                    "id": "s1-agt-001",
                    "computerName": "wkstn-01.example.test",
                    "osType": "windows",
                    "siteId": "site-1001",
                    "siteName": "MDR-ALPHA",
                    "accountId": "acc-1",
                    "isActive": True,
                    "infected": True,
                    "networkStatus": "connected",
                    "lastActiveDate": now,
                }
            ],
            "activities": [
                {
                    "id": "s1-act-001",
                    "activityType": 4001,
                    "primaryDescription": "Threat detected on wkstn-01.example.test",
                    "siteId": "site-1001",
                    "accountId": "acc-1",
                    "createdAt": now,
                }
            ],
            "timelines": {
                "s1-thr-001": [
                    {
                        "id": "tl-1",
                        "activityType": 4001,
                        "primaryDescription": "Initial detection",
                        "createdAt": now,
                    }
                ]
            },
            "notes": {},
            "id_counter": 0,
            "page_size_cap": None,
            "dv_queries": {},
            "dv_events": [
                {
                    "id": "dv-evt-001",
                    "eventType": "Process Creation",
                    "processName": "powershell.exe",
                    "processCmd": "powershell.exe -EncodedCommand SQBFAFgA",
                    "agentName": "wkstn-01.example.test",
                    "siteId": "site-1001",
                    "createdAt": now,
                },
                {
                    "id": "dv-evt-002",
                    "eventType": "IP Connect",
                    "dstIp": "198.51.100.42",
                    "dstPort": 443,
                    "agentName": "wkstn-01.example.test",
                    "siteId": "site-1001",
                    "createdAt": now,
                },
            ],
        }

    def _paginate_s1_locked(
        self,
        items: Sequence[dict[str, Any]],
        query: Mapping[str, list[str]],
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        raw_cursor = (query.get("cursor") or [""])[0].strip()
        offset = 0
        if raw_cursor:
            decoded_cursor = raw_cursor
            if not raw_cursor.isdigit() and not raw_cursor.startswith("offset:"):
                try:
                    decoded_cursor = base64.b64decode(raw_cursor, validate=True).decode("utf-8")
                except Exception:
                    decoded_cursor = raw_cursor
            if decoded_cursor.startswith("offset:"):
                try:
                    offset = max(0, int(decoded_cursor.split(":", 1)[1]))
                except ValueError:
                    offset = 0
            elif decoded_cursor.isdigit():
                offset = max(0, int(decoded_cursor))

        raw_limit = (query.get("limit") or ["1000"])[0].strip()
        try:
            limit = max(1, int(raw_limit))
        except ValueError:
            limit = 1000
        cap = self.state.get("page_size_cap")
        if isinstance(cap, int) and not isinstance(cap, bool) and cap > 0:
            limit = min(limit, cap)

        total = len(items)
        sliced = copy.deepcopy(list(items[offset : offset + limit]))
        next_offset = offset + len(sliced)
        next_cursor: str | None = None
        if sliced and next_offset < total:
            next_cursor = base64.b64encode(
                f"offset:{next_offset}".encode("ascii")
            ).decode("ascii")
        return sliced, {"nextCursor": next_cursor, "totalItems": total}

    def forbidden_requests(self) -> list[dict[str, Any]]:
        """Return any recorded wire requests hitting forbidden agent/mitigation/admin S1 paths."""
        forbidden_prefixes = (
            "/web/api/v2.1/agents/actions/",
            "/web/api/v2.1/threats/mitigate/",
            "/web/api/v2.1/threats/add-to-exclusions",
            "/web/api/v2.1/exclusions",
            "/web/api/v2.1/restrictions",
            "/web/api/v2.1/sites",
            "/web/api/v2.1/users",
            "/web/api/v2.1/service-users",
        )
        with self._lock:
            return [
                copy.deepcopy(req)
                for req in self.requests_log
                if any(str(req.get("path", "")).startswith(p) for p in forbidden_prefixes)
            ]

    def _route_locked(
        self,
        *,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        json_body: Any,
        form_data: dict[str, list[str]],
    ) -> tuple[int, Any, dict[str, str]]:
        auth = _header_ci(headers, "Authorization")
        if not auth.startswith("ApiToken ") or auth[9:].strip() not in self.valid_tokens:
            return 401, {"errors": [{"code": 401001, "title": "Unauthorized"}]}, {}

        prefix = "/web/api/v2.1/"
        if not path.startswith(prefix):
            return 404, {"errors": [{"code": 404001, "title": "Not found"}]}, {}
        subpath = path[len(prefix) :].strip("/")
        body = json_body if isinstance(json_body, dict) else {}

        if subpath == "system/info" and method == "GET":
            return 200, {"data": {"release": "24.2", "version": "24.2.1"}, "errors": []}, {}

        if subpath == "threats" and method == "GET":
            items, pagination = self._paginate_s1_locked(self.state["threats"], query)
            return (
                200,
                {
                    "data": items,
                    "pagination": pagination,
                    "errors": [],
                },
                {},
            )

        m_tl = re.match(r"^threats/([^/]+)/timeline$", subpath)
        if m_tl and method == "GET":
            tid = urllib.parse.unquote(m_tl.group(1))
            items, pagination = self._paginate_s1_locked(
                self.state["timelines"].get(tid, []), query
            )
            return (
                200,
                {
                    "data": items,
                    "pagination": pagination,
                    "errors": [],
                },
                {},
            )

        m_notes_get = re.match(r"^threats/([^/]+)/notes$", subpath)
        if m_notes_get and method == "GET":
            tid = urllib.parse.unquote(m_notes_get.group(1))
            raw_notes = self.state["notes"].get(tid, [])
            note_items = [
                n
                if isinstance(n, dict)
                else {
                    "id": f"s1note-{idx + 1}",
                    "text": str(n),
                    "creatorName": "S1 Analyst",
                    "createdAt": _now_iso(),
                }
                for idx, n in enumerate(raw_notes)
            ]
            items, pagination = self._paginate_s1_locked(note_items, query)
            return (
                200,
                {
                    "data": items,
                    "pagination": pagination,
                    "errors": [],
                },
                {},
            )

        if subpath == "threats/notes" and method == "POST":
            flt = body.get("filter") or {}
            ids = {str(x) for x in (flt.get("ids") or []) if str(x).strip()}
            text = str((body.get("data") or {}).get("text") or "").strip()
            if not ids or not text:
                return 400, {"errors": [{"code": 400010, "title": "filter.ids and data.text required"}]}, {}
            affected = 0
            for t in self.state["threats"]:
                if t["id"] in ids:
                    affected += 1
                    self.state["notes"].setdefault(t["id"], []).append(text)
                    self.state["timelines"].setdefault(t["id"], []).append(
                        {
                            "id": f"tl-note-{len(self.state['timelines'].get(t['id'], [])) + 1}",
                            "activityType": 4099,
                            "primaryDescription": text,
                            "createdAt": _now_iso(),
                        }
                    )
            return 200, {"data": {"affected": affected}, "errors": []}, {}

        if subpath == "threats/analyst-verdict" and method == "POST":
            flt = body.get("filter") or {}
            ids = {str(x) for x in (flt.get("ids") or []) if str(x).strip()}
            verdict = str((body.get("data") or {}).get("analystVerdict") or "").strip()
            affected = 0
            for t in self.state["threats"]:
                if t["id"] in ids:
                    t.setdefault("threatInfo", {})["analystVerdict"] = verdict
                    affected += 1
            return 200, {"data": {"affected": affected}, "errors": []}, {}

        if subpath == "threats/incident" and method == "POST":
            flt = body.get("filter") or {}
            ids = {str(x) for x in (flt.get("ids") or []) if str(x).strip()}
            status = str((body.get("data") or {}).get("incidentStatus") or "").strip()
            affected = 0
            for t in self.state["threats"]:
                if t["id"] in ids:
                    t.setdefault("threatInfo", {})["incidentStatus"] = status
                    affected += 1
            return 200, {"data": {"affected": affected}, "errors": []}, {}

        if subpath == "cloud-detection/alerts" and method == "GET":
            items, pagination = self._paginate_s1_locked(self.state["cloud_alerts"], query)
            return (
                200,
                {
                    "data": items,
                    "pagination": pagination,
                    "errors": [],
                },
                {},
            )

        if subpath in ("cloud-detection/alerts/analyst-verdict", "cloud-detection/alerts/incident") and method == "POST":
            flt = body.get("filter") or {}
            ids = {str(x) for x in (flt.get("ids") or []) if str(x).strip()}
            d = body.get("data") or {}
            affected = 0
            for a in self.state["cloud_alerts"]:
                if a["id"] in ids:
                    ai = a.setdefault("alertInfo", {})
                    if subpath.endswith("analyst-verdict") and "analystVerdict" in d:
                        ai["analystVerdict"] = d["analystVerdict"]
                    if subpath.endswith("incident") and "incidentStatus" in d:
                        ai["incidentStatus"] = d["incidentStatus"]
                    affected += 1
            return 200, {"data": {"affected": affected}, "errors": []}, {}

        if subpath == "agents" and method == "GET":
            items, pagination = self._paginate_s1_locked(self.state["agents"], query)
            return (
                200,
                {
                    "data": items,
                    "pagination": pagination,
                    "errors": [],
                },
                {},
            )

        if subpath == "agents/count" and method == "GET":
            return 200, {"data": {"total": len(self.state["agents"])}, "errors": []}, {}

        if subpath == "activities" and method == "GET":
            items, pagination = self._paginate_s1_locked(self.state["activities"], query)
            return (
                200,
                {
                    "data": items,
                    "pagination": pagination,
                    "errors": [],
                },
                {},
            )

        if subpath == "dv/init-query" and method == "POST":
            dv_query_text = str(body.get("query") or "").strip()
            if not dv_query_text:
                return 400, {"errors": [{"code": 400010, "title": "query is required"}]}, {}
            self.state["id_counter"] += 1
            qid = f"dv-q-{self.state['id_counter']}"
            self.state["dv_queries"][qid] = {
                "queryId": qid,
                "query": dv_query_text,
                "responseState": "FINISHED",
                "progressStatus": 100,
                "events": copy.deepcopy(self.state["dv_events"]),
            }
            return 200, {"data": {"queryId": qid}, "errors": []}, {}

        if subpath == "dv/query-status" and method == "GET":
            qid = (query.get("queryId") or [""])[0].strip()
            qobj = self.state["dv_queries"].get(qid)
            if qobj is None:
                return 404, {"errors": [{"code": 404001, "title": f"Unknown DV queryId: {qid}"}]}, {}
            return (
                200,
                {
                    "data": {
                        "queryId": qid,
                        "responseState": qobj["responseState"],
                        "progressStatus": qobj["progressStatus"],
                    },
                    "errors": [],
                },
                {},
            )

        if subpath == "dv/events" and method == "GET":
            qid = (query.get("queryId") or [""])[0].strip()
            qobj = self.state["dv_queries"].get(qid)
            if qobj is None:
                return 404, {"errors": [{"code": 404001, "title": f"Unknown DV queryId: {qid}"}]}, {}
            items, pagination = self._paginate_s1_locked(qobj["events"], query)
            return (
                200,
                {
                    "data": items,
                    "pagination": pagination,
                    "errors": [],
                },
                {},
            )

        return 404, {"errors": [{"code": 404001, "title": f"Unknown S1 endpoint: {method} {path}"}]}, {}


# ======================================================================
# 4. OpenAI-Compatible & Ollama-Compatible LLM HTTP Mock Server
# ======================================================================


class MockLLMHTTPServer(_BaseHTTPMockServer):
    """Local OpenAI-compatible & Ollama-compatible mock LLM server."""

    def __init__(self) -> None:
        self._responder: Callable[[dict[str, Any]], dict[str, Any]] | None = None
        super().__init__()
        self.ollama_base_url: str = self.base_url
        self.openai_base_url: str = f"{self.base_url}/v1"

    def _reset_state_locked(self) -> None:
        self._responder = None
        self.state = {
            "ollama_models": [
                {"name": "llama3.2:latest", "model": "llama3.2:latest", "size": 2048000000},
                {"name": "qwen2.5:14b", "model": "qwen2.5:14b", "size": 8192000000},
            ],
            "openai_models": [
                {"id": "qwen2.5-coder:7b", "object": "model", "owned_by": "local.example.test"},
                {"id": "deepseek-r1:14b", "object": "model", "owned_by": "local.example.test"},
            ],
            "queued_responses": [],
            "required_api_key": None,
        }

    def set_required_api_key(self, key: str | None) -> None:
        with self._lock:
            self.state["required_api_key"] = key

    def set_responder(self, fn: Callable[[dict[str, Any]], dict[str, Any]] | None) -> None:
        with self._lock:
            self._responder = fn

    def queue_response(
        self,
        *,
        content: str = "",
        reasoning_content: str = "",
        tool_calls: list[dict[str, Any]] | None = None,
        chunks: list[str] | None = None,
        reasoning_chunks: list[str] | None = None,
        status_code: int = 200,
    ) -> None:
        with self._lock:
            self.state["queued_responses"].append(
                {
                    "content": content,
                    "reasoning_content": reasoning_content,
                    "tool_calls": copy.deepcopy(tool_calls) if tool_calls is not None else None,
                    "chunks": list(chunks) if chunks is not None else None,
                    "reasoning_chunks": (
                        list(reasoning_chunks) if reasoning_chunks is not None else None
                    ),
                    "status_code": int(status_code),
                }
            )

    def clear_queued_responses(self) -> None:
        with self._lock:
            self.state["queued_responses"].clear()

    def _pop_queued_or_responder_locked(
        self,
    ) -> tuple[dict[str, Any] | None, Callable[[dict[str, Any]], dict[str, Any]] | None]:
        with self._lock:
            queued: list[dict[str, Any]] = self.state["queued_responses"]
            if queued:
                return queued.pop(0), None
            return None, self._responder

    def _resolve_reply(
        self,
        *,
        provider: str,
        path: str,
        messages: Sequence[Mapping[str, Any]],
        tools: Sequence[Any],
    ) -> dict[str, Any]:
        queued_reply, responder = self._pop_queued_or_responder_locked()
        if queued_reply is not None:
            return queued_reply

        if responder is not None:
            return dict(
                responder(
                    {
                        "provider": provider,
                        "path": path,
                        "messages": copy.deepcopy(list(messages)),
                        "tools": copy.deepcopy(list(tools)),
                    }
                )
            )

        joined = " ".join(str(m.get("content") or "") for m in messages).lower()
        if "3-4" in joined or "3–4" in joined or "concise" in joined and "closing note" in joined:
            note = (
                "Verdict: True Positive — suspicious PowerShell execution observed on wkstn-01.\n"
                "Scope: Single host wkstn-01.example.test (TENANT_ALPHA), IOC 198.51.100.42.\n"
                "Action: Case triaged and closed with verified containment evidence."
            )
            return {
                "content": note,
                "reasoning_content": "Reviewing correlated ES and S1 context for concise closing note.",
                "chunks": [note],
                "reasoning_chunks": ["Reviewing correlated ES and S1 context..."],
                "tool_calls": None,
                "status_code": 200,
            }

        return {
            "content": "SOCLens mock LLM analysis complete.",
            "reasoning_content": "Analyzing correlated telemetry indicators.",
            "chunks": ["SOCLens mock ", "LLM analysis complete."],
            "reasoning_chunks": ["Analyzing correlated ", "telemetry indicators."],
            "tool_calls": None,
            "status_code": 200,
        }

    def _handle_request(
        self,
        handler: BaseHTTPRequestHandler,
        *,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: dict[str, str],
        json_body: Any,
        form_data: dict[str, list[str]],
    ) -> None:
        with self._lock:
            req_key = self.state.get("required_api_key")
            ollama_models = (
                copy.deepcopy(self.state["ollama_models"])
                if path == "/api/tags" and method == "GET"
                else None
            )
            openai_models = (
                copy.deepcopy(self.state["openai_models"])
                if path == "/v1/models" and method == "GET"
                else None
            )

        if path.startswith("/v1/") and req_key:
            auth = _header_ci(headers, "Authorization")
            if not auth.startswith("Bearer ") or auth[7:].strip() != req_key:
                self._send_json(
                    handler,
                    401,
                    {"error": {"message": "Invalid API key", "type": "authentication_error"}},
                )
                return

        if ollama_models is not None:
            self._send_json(handler, 200, {"models": ollama_models})
            return

        if openai_models is not None:
            self._send_json(handler, 200, {"object": "list", "data": openai_models})
            return

        if path == "/api/chat" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            messages = body.get("messages")
            if not isinstance(messages, list) or not messages:
                self._send_json(handler, 400, {"error": "messages must not be empty"})
                return
            model = str(body.get("model") or "llama3.2:latest")
            stream = bool(body.get("stream", False))
            tools = body.get("tools") or []
            reply = self._resolve_reply(
                provider="ollama",
                path=path,
                messages=messages,
                tools=tools,
            )
            status = int(reply.get("status_code") or 200)
            if status >= 400:
                self._send_json(handler, status, {"error": reply.get("content") or "Mock error"})
                return

            msg_payload: dict[str, Any] = {
                "role": "assistant",
                "content": str(reply.get("content") or ""),
            }
            if reply.get("reasoning_content"):
                msg_payload["thinking"] = str(reply["reasoning_content"])
            if reply.get("tool_calls"):
                msg_payload["tool_calls"] = copy.deepcopy(reply["tool_calls"])

            if not stream:
                self._send_json(
                    handler,
                    200,
                    {
                        "model": model,
                        "created_at": _now_iso(),
                        "message": msg_payload,
                        "done": True,
                    },
                )
                return

            lines: list[str] = []
            for rchunk in reply.get("reasoning_chunks") or (
                [reply["reasoning_content"]] if reply.get("reasoning_content") else []
            ):
                lines.append(
                    json.dumps(
                        {
                            "model": model,
                            "created_at": _now_iso(),
                            "message": {"role": "assistant", "content": "", "thinking": rchunk},
                            "done": False,
                        }
                    )
                )
            content_chunks = reply.get("chunks") or (
                [reply["content"]] if reply.get("content") else []
            )
            for chunk in content_chunks:
                lines.append(
                    json.dumps(
                        {
                            "model": model,
                            "created_at": _now_iso(),
                            "message": {"role": "assistant", "content": chunk},
                            "done": False,
                        }
                    )
                )
            final_msg: dict[str, Any] = {"role": "assistant", "content": ""}
            if reply.get("tool_calls"):
                final_msg["tool_calls"] = copy.deepcopy(reply["tool_calls"])
            lines.append(
                json.dumps(
                    {
                        "model": model,
                        "created_at": _now_iso(),
                        "message": final_msg,
                        "done": True,
                    }
                )
            )
            self._send_raw(handler, 200, ("\n".join(lines) + "\n").encode("utf-8"), "application/x-ndjson")
            return

        if path == "/v1/chat/completions" and method == "POST":
            body = json_body if isinstance(json_body, dict) else {}
            messages = body.get("messages")
            if not isinstance(messages, list) or not messages:
                self._send_json(
                    handler,
                    400,
                    {"error": {"message": "messages must not be empty"}},
                )
                return
            model = str(body.get("model") or "qwen2.5-coder:7b")
            stream = bool(body.get("stream", False))
            tools = body.get("tools") or []
            reply = self._resolve_reply(
                provider="openai",
                path=path,
                messages=messages,
                tools=tools,
            )
            status = int(reply.get("status_code") or 200)
            if status >= 400:
                self._send_json(
                    handler,
                    status,
                    {"error": {"message": reply.get("content") or "Mock error"}},
                )
                return

            if not stream:
                msg_obj: dict[str, Any] = {
                    "role": "assistant",
                    "content": str(reply.get("content") or ""),
                }
                if reply.get("reasoning_content"):
                    msg_obj["reasoning_content"] = str(reply["reasoning_content"])
                if reply.get("tool_calls"):
                    msg_obj["tool_calls"] = copy.deepcopy(reply["tool_calls"])
                self._send_json(
                    handler,
                    200,
                    {
                        "id": "chatcmpl-v28-1",
                        "object": "chat.completion",
                        "model": model,
                        "choices": [
                            {
                                "index": 0,
                                "message": msg_obj,
                                "finish_reason": "tool_calls" if reply.get("tool_calls") else "stop",
                            }
                        ],
                    },
                )
                return

            events: list[str] = []
            for rchunk in reply.get("reasoning_chunks") or (
                [reply["reasoning_content"]] if reply.get("reasoning_content") else []
            ):
                events.append(
                    "data: "
                    + json.dumps(
                        {
                            "id": "chatcmpl-v28-1",
                            "object": "chat.completion.chunk",
                            "model": model,
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {"reasoning_content": rchunk},
                                    "finish_reason": None,
                                }
                            ],
                        }
                    )
                )
            if reply.get("tool_calls"):
                for idx, tc in enumerate(reply["tool_calls"]):
                    fn = tc.get("function") if isinstance(tc.get("function"), Mapping) else tc
                    raw_args = fn.get("arguments")
                    args_str = (
                        raw_args
                        if isinstance(raw_args, str)
                        else json.dumps(raw_args or {})
                    )
                    events.append(
                        "data: "
                        + json.dumps(
                            {
                                "id": "chatcmpl-v28-1",
                                "object": "chat.completion.chunk",
                                "model": model,
                                "choices": [
                                    {
                                        "index": 0,
                                        "delta": {
                                            "tool_calls": [
                                                {
                                                    "index": idx,
                                                    "id": tc.get("id") or f"call_{idx + 1}",
                                                    "type": "function",
                                                    "function": {
                                                        "name": str(fn.get("name") or ""),
                                                        "arguments": args_str,
                                                    },
                                                }
                                            ]
                                        },
                                        "finish_reason": None,
                                    }
                                ],
                            }
                        )
                    )
            content_chunks = reply.get("chunks") or (
                [reply["content"]] if reply.get("content") else []
            )
            for chunk in content_chunks:
                events.append(
                    "data: "
                    + json.dumps(
                        {
                            "id": "chatcmpl-v28-1",
                            "object": "chat.completion.chunk",
                            "model": model,
                            "choices": [
                                {"index": 0, "delta": {"content": chunk}, "finish_reason": None}
                            ],
                        }
                    )
                )
            events.append(
                "data: "
                + json.dumps(
                    {
                        "id": "chatcmpl-v28-1",
                        "object": "chat.completion.chunk",
                        "model": model,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {},
                                "finish_reason": "tool_calls" if reply.get("tool_calls") else "stop",
                            }
                        ],
                    }
                )
            )
            events.append("data: [DONE]")
            self._send_raw(
                handler,
                200,
                ("\n\n".join(events) + "\n\n").encode("utf-8"),
                "text/event-stream",
            )
            return

        self._send_json(handler, 404, {"error": f"Unknown LLM endpoint: {method} {path}"})
