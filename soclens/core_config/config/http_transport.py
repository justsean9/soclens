"""SSL verification, proxy resolution, abortable HTTP/HTTPS transport, and ConfiguredSession."""

from __future__ import annotations

import os
import socket
import ssl
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests
import urllib3
import urllib3.connection
from requests.adapters import HTTPAdapter
from requests.utils import should_bypass_proxies

from soclens.core_config.config.models import (
    _clean_optional_str,
    _eff_setting,
)
from soclens.core_config.settings import (
    get_saved_setting,
    get_session_override,
)

_TRUTHY_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})
_FALSY_VALUES: frozenset[str] = frozenset({"0", "false", "no", "off"})


def get_tls_min_version() -> ssl.TLSVersion:
    """Return the configured minimum TLS protocol version (defaults to TLS 1.3)."""
    raw = _eff_setting("tls_min_version")
    cleaned = str(raw or "").strip().lower()
    if cleaned in {"1.2", "tlsv1.2", "tls1.2"}:
        return ssl.TLSVersion.TLSv1_2
    return ssl.TLSVersion.TLSv1_3


def parse_ssl_verify(
    raw_value: bool | str | Path | None,
    *,
    default: bool = True,
) -> bool | str:
    """Normalize an SSL verification setting into bool or CA bundle path string."""
    if raw_value is None:
        return default
    if isinstance(raw_value, bool):
        return raw_value
    if isinstance(raw_value, Path):
        return str(raw_value.expanduser())
    cleaned = raw_value.strip()
    if not cleaned:
        return default
    lowered = cleaned.lower()
    if lowered in _TRUTHY_VALUES:
        return True
    if lowered in _FALSY_VALUES:
        return False
    return os.path.expanduser(cleaned)


def is_global_insecure_ssl() -> bool:
    """Return True when ``SOCLENS_INSECURE_SSL`` enables global insecure SSL mode."""
    raw = _clean_optional_str(os.environ.get("SOCLENS_INSECURE_SSL"))
    return raw is not None and raw.lower() in _TRUTHY_VALUES


def has_rf_ssl_env_override() -> bool:
    """Return True if any Recorded Future / web SSL environment override is set."""
    for env_name in ("RF_VERIFY_SSL", "RF_INSECURE_SSL", "SOCLENS_INSECURE_SSL", "RF_CA_BUNDLE"):
        if _clean_optional_str(os.environ.get(env_name)) is not None:
            return True
    return False


def has_rf_ssl_config_override() -> bool:
    """Return True if any SSL override is configured via env, session, or saved settings."""
    if has_rf_ssl_env_override():
        return True
    for key in ("rf_verify_ssl", "rf_ca_bundle"):
        has_sess, sess_val = get_session_override(key)
        if has_sess and sess_val is not None:
            return True
        if get_saved_setting(key) is not None:
            return True
    return False


def get_rf_verify_ssl(
    explicit: bool | str | Path | None = None,
    *,
    insecure: bool | None = None,
    ca_bundle: str | Path | None = None,
) -> bool | str:
    """Resolve SSL verification mode for Recorded Future API and web requests.

    Precedence:
    1. ``insecure is True`` -> ``False``
    2. Explicit ``ca_bundle`` path
    3. ``explicit`` bool/path string
    4. ``insecure is False`` -> ``True``
    5. ``SOCLENS_INSECURE_SSL`` global process insecure flag (from ``-k`` / ``--insecure``)
    6. Active session override (``rf_verify_ssl`` / ``rf_ca_bundle``)
    7. ``RF_VERIFY_SSL`` environment variable
    8. ``RF_INSECURE_SSL`` / ``SOCLENS_INSECURE_SSL`` (falsy override) environment variable
    9. ``RF_CA_BUNDLE`` environment variable
    10. Saved ``rf_verify_ssl`` / ``rf_ca_bundle`` in per-user settings
    11. Default ``True`` (``requests`` still honors ``REQUESTS_CA_BUNDLE`` / ``CURL_CA_BUNDLE``)
    """
    if insecure is True:
        return False

    if ca_bundle is not None:
        cleaned_ca = _clean_optional_str(str(ca_bundle))
        if cleaned_ca:
            return os.path.expanduser(cleaned_ca)

    if explicit is not None:
        return parse_ssl_verify(explicit, default=True)

    if insecure is False:
        return True

    if is_global_insecure_ssl():
        return False

    has_sess_verify, sess_verify = get_session_override("rf_verify_ssl")
    has_sess_ca, sess_ca = get_session_override("rf_ca_bundle")
    if has_sess_verify and sess_verify is not None:
        parsed_sess = parse_ssl_verify(sess_verify, default=True)
        if parsed_sess is False or not (has_sess_ca and sess_ca):
            return parsed_sess
    if has_sess_ca and sess_ca is not None:
        return os.path.expanduser(sess_ca)

    env_verify = _clean_optional_str(os.environ.get("RF_VERIFY_SSL"))
    if env_verify is not None:
        return parse_ssl_verify(env_verify, default=True)

    env_insecure = _clean_optional_str(os.environ.get("RF_INSECURE_SSL")) or _clean_optional_str(
        os.environ.get("SOCLENS_INSECURE_SSL")
    )
    if env_insecure is not None:
        lowered = env_insecure.lower()
        if lowered in _TRUTHY_VALUES:
            return False
        if lowered in _FALSY_VALUES:
            return True

    env_ca = _clean_optional_str(os.environ.get("RF_CA_BUNDLE"))
    if env_ca is not None:
        return os.path.expanduser(env_ca)

    saved_verify = get_saved_setting("rf_verify_ssl")
    if saved_verify is not None:
        return parse_ssl_verify(saved_verify, default=True)

    saved_ca = get_saved_setting("rf_ca_bundle")
    if saved_ca is not None:
        return os.path.expanduser(saved_ca)

    return True


def format_ssl_verify_status(verify_ssl: bool | str) -> str:
    """Return a concise human-readable description of the active SSL verify state."""
    if verify_ssl is False:
        return "INSECURE (Disabled - Proxy Mode)"
    if isinstance(verify_ssl, str):
        return f"Custom CA ({verify_ssl})"
    env_ca = _clean_optional_str(os.environ.get("REQUESTS_CA_BUNDLE")) or _clean_optional_str(
        os.environ.get("CURL_CA_BUNDLE")
    )
    if env_ca:
        return f"Enabled (Env CA: {env_ca})"
    return "Enabled (Verified)"


def _mask_proxy_url(raw_url: str) -> str:
    """Mask any userinfo credentials inside a proxy URL while keeping host/port visible."""
    cleaned = raw_url.strip()
    has_scheme = "://" in cleaned
    try:
        parsed = urlsplit(cleaned if has_scheme else f"//{cleaned}")
        has_creds = parsed.username is not None or parsed.password is not None
        if not has_creds:
            return cleaned
        host = parsed.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        port_suffix = f":{parsed.port}" if parsed.port is not None else ""
        scheme_prefix = f"{parsed.scheme}://" if has_scheme and parsed.scheme else ""
        return f"{scheme_prefix}***@{host}{port_suffix}{parsed.path}"
    except ValueError:
        return "***"


def get_proxy_settings() -> dict[str, str]:
    """Return effective proxy settings (``https``, ``http``, ``no_proxy``)."""
    proxies: dict[str, str] = {}
    https_proxy = _eff_setting("https_proxy")
    http_proxy = _eff_setting("http_proxy")
    no_proxy = _eff_setting("no_proxy")
    if https_proxy:
        proxies["https"] = https_proxy
    if http_proxy:
        proxies["http"] = http_proxy
    if no_proxy:
        proxies["no_proxy"] = no_proxy
    return proxies


def get_saved_proxies_for_url(url: str) -> dict[str, str]:
    """Return configured HTTP/HTTPS proxies for ``url`` unless bypassed by ``no_proxy``."""
    effective_no_proxy = _eff_setting("no_proxy")
    if should_bypass_proxies(url, no_proxy=effective_no_proxy):
        return {}
    result: dict[str, str] = {}
    https_proxy = _eff_setting("https_proxy")
    http_proxy = _eff_setting("http_proxy")
    if https_proxy:
        result["https"] = https_proxy
    if http_proxy:
        result["http"] = http_proxy
    return result


_HTTP_CANCEL_TLS = threading.local()


def _register_http_abort_target(
    *,
    conn: Any = None,
    sock: Any = None,
    resp: Any = None,
) -> None:
    reg = getattr(_HTTP_CANCEL_TLS, "register", None)
    if callable(reg):
        reg(conn=conn, sock=sock, resp=resp)


def _extract_response_socket(resp: Any) -> socket.socket | None:
    raw = getattr(resp, "raw", None)
    if raw is None:
        return None
    for attr in ("_connection", "connection"):
        conn = getattr(raw, attr, None)
        sock = getattr(conn, "sock", None) if conn is not None else None
        if isinstance(sock, socket.socket):
            return sock
    try:
        fp_sock = raw._fp.fp.raw._sock
        if isinstance(fp_sock, socket.socket):
            return fp_sock
    except Exception:
        pass
    return None


def _abort_socket_safely(sock: Any) -> None:
    if not isinstance(sock, socket.socket):
        return
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


class _AbortableHTTPConnection(urllib3.connection.HTTPConnection):
    """``urllib3`` HTTP connection that registers active sockets for cancellation."""

    def _new_conn(self) -> socket.socket:
        sock = super()._new_conn()
        _register_http_abort_target(conn=self, sock=sock)
        return sock

    def connect(self) -> None:
        _register_http_abort_target(conn=self)
        super().connect()
        _register_http_abort_target(conn=self, sock=getattr(self, "sock", None))

    def request(  # type: ignore[override]
        self,
        method: str,
        url: str,
        body: Any = None,
        headers: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> None:
        _register_http_abort_target(conn=self, sock=getattr(self, "sock", None))
        super().request(method, url, body=body, headers=headers, **kwargs)

    def getresponse(self) -> Any:
        _register_http_abort_target(conn=self, sock=getattr(self, "sock", None))
        return super().getresponse()


class _AbortableHTTPSConnection(urllib3.connection.HTTPSConnection):
    """``urllib3`` HTTPS connection that registers active sockets for cancellation."""

    def _new_conn(self) -> socket.socket:
        sock = super()._new_conn()
        _register_http_abort_target(conn=self, sock=sock)
        return sock

    def connect(self) -> None:
        _register_http_abort_target(conn=self)
        super().connect()
        _register_http_abort_target(conn=self, sock=getattr(self, "sock", None))

    def request(  # type: ignore[override]
        self,
        method: str,
        url: str,
        body: Any = None,
        headers: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> None:
        _register_http_abort_target(conn=self, sock=getattr(self, "sock", None))
        super().request(method, url, body=body, headers=headers, **kwargs)

    def getresponse(self) -> Any:
        _register_http_abort_target(conn=self, sock=getattr(self, "sock", None))
        return super().getresponse()


class _AbortableHTTPConnectionPool(urllib3.HTTPConnectionPool):
    ConnectionCls = _AbortableHTTPConnection


class _AbortableHTTPSConnectionPool(urllib3.HTTPSConnectionPool):
    ConnectionCls = _AbortableHTTPSConnection


DEFAULT_HTTP_POOL_CONNECTIONS: int = 32
DEFAULT_HTTP_POOL_MAXSIZE: int = 64


class AbortableHTTPAdapter(HTTPAdapter):
    """``HTTPAdapter`` mounting high-concurrency abortable HTTP/HTTPS connection pools."""

    def __init__(
        self,
        pool_connections: int = DEFAULT_HTTP_POOL_CONNECTIONS,
        pool_maxsize: int = DEFAULT_HTTP_POOL_MAXSIZE,
        max_retries: Any = 0,
        pool_block: bool = False,
    ) -> None:
        super().__init__(
            pool_connections=pool_connections,
            pool_maxsize=pool_maxsize,
            max_retries=max_retries,
            pool_block=pool_block,
        )

    @staticmethod
    def _patch_pool_manager(manager: Any) -> None:
        pool_map = getattr(manager, "pool_classes_by_scheme", None)
        if isinstance(pool_map, dict):
            pool_map["http"] = _AbortableHTTPConnectionPool
            pool_map["https"] = _AbortableHTTPSConnectionPool

    def init_poolmanager(
        self,
        connections: int,
        maxsize: int,
        block: bool = False,
        **pool_kwargs: Any,
    ) -> Any:
        if "ssl_context" not in pool_kwargs:
            ctx = ssl.create_default_context()
            ctx.minimum_version = get_tls_min_version()
            pool_kwargs["ssl_context"] = ctx
        res = super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)
        self._patch_pool_manager(self.poolmanager)
        return res

    def proxy_manager_for(self, proxy: str, **proxy_kwargs: Any) -> Any:
        if "ssl_context" not in proxy_kwargs:
            ctx = ssl.create_default_context()
            ctx.minimum_version = get_tls_min_version()
            proxy_kwargs["ssl_context"] = ctx
        manager = super().proxy_manager_for(proxy, **proxy_kwargs)
        if not str(proxy or "").lower().startswith("socks"):
            self._patch_pool_manager(manager)
        return manager


class HTTPCancelScope:
    """Tracks sockets/connections/responses opened by one thread for immediate abort."""

    def __init__(self, stop_event: threading.Event) -> None:
        self.stop_event = stop_event
        self.done_event = threading.Event()
        self._lock = threading.Lock()
        self._aborted = False
        self._conns: list[Any] = []
        self._socks: list[socket.socket] = []
        self._responses: list[Any] = []

    def register(self, *, conn: Any = None, sock: Any = None, resp: Any = None) -> None:
        with self._lock:
            if conn is not None and conn not in self._conns:
                self._conns.append(conn)
            if isinstance(sock, socket.socket) and sock not in self._socks:
                self._socks.append(sock)
            if resp is not None and resp not in self._responses:
                self._responses.append(resp)
            aborted = self._aborted
        if aborted:
            self._abort_single(conn=conn, sock=sock, resp=resp)

    @staticmethod
    def _abort_single(*, conn: Any = None, sock: Any = None, resp: Any = None) -> None:
        if sock is not None:
            _abort_socket_safely(sock)
        if resp is not None:
            _abort_socket_safely(_extract_response_socket(resp))
            close_resp = getattr(resp, "close", None)
            if callable(close_resp):
                try:
                    close_resp()
                except Exception:
                    pass
        if conn is not None:
            _abort_socket_safely(getattr(conn, "sock", None))
            close_conn = getattr(conn, "close", None)
            if callable(close_conn):
                try:
                    close_conn()
                except Exception:
                    pass

    def abort(self) -> None:
        with self._lock:
            self._aborted = True
            socks = list(self._socks)
            conns = list(self._conns)
            responses = list(self._responses)
        for s in socks:
            self._abort_single(sock=s)
        for resp in responses:
            self._abort_single(resp=resp)
        for conn in conns:
            self._abort_single(conn=conn)

    def close(self) -> None:
        self.done_event.set()
        with self._lock:
            self._conns.clear()
            self._socks.clear()
            self._responses.clear()


class _GlobalHTTPAbortWatcher:
    """Single process-wide daemon thread multiplexing HTTP abort checks across active requests."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._active: dict[int, tuple[threading.Event, HTTPCancelScope]] = {}
        self._thread: threading.Thread | None = None

    def _ensure_started_locked(self) -> None:
        if self._thread is None or not self._thread.is_alive():
            self._thread = threading.Thread(
                target=self._run,
                name="soclens-http-abort-multiplexer",
                daemon=True,
            )
            self._thread.start()

    def register(self, stop_event: threading.Event, scope: HTTPCancelScope) -> None:
        with self._cond:
            self._active[id(scope)] = (stop_event, scope)
            self._ensure_started_locked()
            self._cond.notify_all()

    def unregister(self, scope: HTTPCancelScope) -> None:
        with self._cond:
            self._active.pop(id(scope), None)

    def _run(self) -> None:
        while True:
            with self._cond:
                while not self._active:
                    self._cond.wait()
                items = list(self._active.values())
            for stop_ev, scope in items:
                if stop_ev.is_set():
                    with self._cond:
                        self._active.pop(id(scope), None)
                    scope.abort()
            with self._cond:
                if self._active:
                    self._cond.wait(timeout=0.025)


_GLOBAL_HTTP_ABORT_WATCHER = _GlobalHTTPAbortWatcher()


@contextmanager
def cancellable_http_call(
    stop_event: threading.Event | None,
    *,
    response: requests.Response | None = None,
) -> Iterator[HTTPCancelScope | None]:
    """Abort active sockets/responses immediately when ``stop_event`` becomes set."""
    if stop_event is None:
        yield None
        return

    scope = HTTPCancelScope(stop_event)
    if response is not None:
        scope.register(resp=response)
    if stop_event.is_set():
        scope.abort()
        yield scope
        return

    prev_reg = getattr(_HTTP_CANCEL_TLS, "register", None)
    _HTTP_CANCEL_TLS.register = scope.register
    _GLOBAL_HTTP_ABORT_WATCHER.register(stop_event, scope)
    try:
        yield scope
    finally:
        _GLOBAL_HTTP_ABORT_WATCHER.unregister(scope)
        scope.close()
        _HTTP_CANCEL_TLS.register = prev_reg


def iter_cancellable_lines(
    response: requests.Response,
    stop_event: threading.Event | None,
) -> Iterator[str | bytes | None]:
    """Yield lines from ``response.iter_lines(decode_unicode=True)`` until EOF or abort."""
    with cancellable_http_call(stop_event, response=response):
        try:
            for raw_line in response.iter_lines(decode_unicode=True):
                if stop_event is not None and stop_event.is_set():
                    break
                yield raw_line
        except (requests.RequestException, urllib3.exceptions.HTTPError, OSError, ValueError):
            if stop_event is not None and stop_event.is_set():
                return
            raise


class ConfiguredSession(requests.Session):
    """``requests.Session`` subclass honoring per-user saved/session proxy settings."""

    def __init__(self) -> None:
        super().__init__()
        adapter_https = AbortableHTTPAdapter()
        adapter_http = AbortableHTTPAdapter()
        self.mount("https://", adapter_https)
        self.mount("http://", adapter_http)

    def merge_environment_settings(
        self,
        url: str,
        proxies: dict[str, str] | None,
        stream: bool | None,
        verify: bool | str | None,
        cert: str | tuple[str, str] | None,
    ) -> dict[str, Any]:
        merged = super().merge_environment_settings(url, proxies, stream, verify, cert)
        if not self.trust_env:
            return merged

        explicit_schemes: set[str] = set()
        if proxies:
            explicit_schemes.update(proxies.keys())
        if self.proxies:
            explicit_schemes.update(self.proxies.keys())

        effective_no_proxy = _eff_setting("no_proxy")
        has_sess_no_proxy, _ = get_session_override("no_proxy")
        has_configured_no_proxy = effective_no_proxy is not None

        merged_proxies = dict(merged.get("proxies") or {})
        if (has_sess_no_proxy or has_configured_no_proxy) and should_bypass_proxies(
            url, no_proxy=effective_no_proxy
        ):
            for key in list(merged_proxies):
                if key not in explicit_schemes:
                    merged_proxies.pop(key, None)
            merged["proxies"] = merged_proxies
            return merged

        for scheme, setting_key in (("https", "https_proxy"), ("http", "http_proxy")):
            if scheme in explicit_schemes:
                continue
            has_sess, sess_val = get_session_override(setting_key)
            if has_sess and sess_val is not None:
                merged_proxies[scheme] = sess_val
            elif scheme not in merged_proxies:
                effective = _eff_setting(setting_key)
                if effective is not None:
                    merged_proxies[scheme] = effective

        merged["proxies"] = merged_proxies
        return merged


def get_proxy_summary() -> str:
    """Summarize active HTTP/HTTPS proxy settings with credentials masked."""
    parts: list[str] = []
    proxy_cfg = get_proxy_settings()
    https_proxy = proxy_cfg.get("https")
    http_proxy = proxy_cfg.get("http")
    if https_proxy:
        parts.append(f"HTTPS={_mask_proxy_url(https_proxy)}")
    if http_proxy:
        parts.append(f"HTTP={_mask_proxy_url(http_proxy)}")
    return " | ".join(parts) if parts else "None (Direct)"
