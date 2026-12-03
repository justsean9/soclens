"""High-efficiency package bridges for JSON, RE2 regexes, DiskCache, timestamps, jq, retries, and keyring.

Automatically leverages compiled C/C++/Rust/async packages already bundled in SOCLens's
wheelhouse (``google-re2``, ``diskcache``, ``python-dateutil``, ``jq``, ``httpx``) as well
as optional ``[perf]`` extras (``orjson``, ``tenacity``, ``keyring``, ``h2``) when installed,
with deterministic pure-Python fallbacks for air-gapped or minimal environments.
"""

from __future__ import annotations

import email.utils
import functools
import json
import logging
import random
import re
import threading
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger("soclens.platform.perf")

# ---------------------------------------------------------------------------
# 1. Fast JSON (orjson -> compact stdlib json fallback)
# ---------------------------------------------------------------------------
_orjson: Any = None
try:
    import orjson as _orjson  # type: ignore[import-not-found,no-redef]

    HAS_ORJSON = True
except ImportError:
    _orjson = None
    HAS_ORJSON = False


def _json_default(obj: Any) -> Any:
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, (set, frozenset)):
        return sorted(obj, key=str)
    return str(obj)


def fast_json_loads(data: str | bytes | bytearray | memoryview) -> Any:
    """Parse JSON string or bytes using ``orjson`` when available, else ``json.loads``."""
    if _orjson is not None:
        return _orjson.loads(data)
    if isinstance(data, memoryview):
        data = data.tobytes()
    return json.loads(data)


def fast_json_dumps_bytes(
    obj: Any,
    *,
    sort_keys: bool = False,
    indent: bool = False,
) -> bytes:
    """Serialize ``obj`` to UTF-8 JSON bytes with zero redundant whitespace by default."""
    if _orjson is not None:
        opts = _orjson.OPT_NON_STR_KEYS
        if sort_keys:
            opts |= _orjson.OPT_SORT_KEYS
        if indent:
            opts |= _orjson.OPT_INDENT_2
        try:
            res: bytes = _orjson.dumps(obj, default=_json_default, option=opts)
            return res
        except TypeError:
            pass
    text = json.dumps(
        obj,
        ensure_ascii=False,
        sort_keys=sort_keys,
        indent=2 if indent else None,
        separators=None if indent else (",", ":"),
        default=_json_default,
    )
    return text.encode("utf-8")


def fast_json_dumps(
    obj: Any,
    *,
    sort_keys: bool = False,
    indent: bool = False,
) -> str:
    """Serialize ``obj`` to a compact UTF-8 JSON ``str``."""
    if _orjson is not None:
        return fast_json_dumps_bytes(obj, sort_keys=sort_keys, indent=indent).decode("utf-8")
    return json.dumps(
        obj,
        ensure_ascii=False,
        sort_keys=sort_keys,
        indent=2 if indent else None,
        separators=None if indent else (",", ":"),
        default=_json_default,
    )


# ---------------------------------------------------------------------------
# 2. Linear-Time O(n) Regex Engine (google-re2 -> stdlib re fallback)
# ---------------------------------------------------------------------------
try:
    import re2 as _re2  # type: ignore[import-untyped]

    HAS_RE2 = True
except ImportError:
    _re2 = None
    HAS_RE2 = False


def compile_fast_regex(pattern: str, flags: int = 0) -> Any:
    """Compile ``pattern`` with Google RE2 (linear-time C++, ReDoS-immune) when supported.

    Automatically falls back to ``re.compile`` when ``google-re2`` is absent or when the
    pattern uses PCRE-specific lookarounds, possessive quantifiers, or backreferences.
    """
    if _re2 is not None and not (flags & ~(re.IGNORECASE | re.MULTILINE | re.DOTALL)):
        inline_flags = ""
        if flags & re.IGNORECASE:
            inline_flags += "i"
        if flags & re.MULTILINE:
            inline_flags += "m"
        if flags & re.DOTALL:
            inline_flags += "s"
        re2_pat = f"(?{inline_flags}){pattern}" if inline_flags else pattern
        try:
            opts = _re2.Options()
            opts.log_errors = False
            return _re2.compile(re2_pat, options=opts)
        except Exception:
            pass
    return re.compile(pattern, flags)


@functools.lru_cache(maxsize=512)
def cached_user_regex(pattern: str, ignore_case: bool = True) -> Any:
    """Compile and cache an untrusted/analyst search regex safely (prefers RE2 to prevent ReDoS)."""
    flags = re.IGNORECASE if ignore_case else 0
    return compile_fast_regex(pattern, flags)


# ---------------------------------------------------------------------------
# 3. Persistent Disk TTL Cache (diskcache -> bounded in-memory TTL fallback)
# ---------------------------------------------------------------------------
_diskcache: Any = None
try:
    import diskcache_community as _diskcache  # type: ignore[import-not-found,import-untyped,no-redef]

    HAS_DISKCACHE = True
except ImportError:
    try:
        import diskcache as _diskcache  # type: ignore[import-not-found,import-untyped,no-redef]

        HAS_DISKCACHE = True
    except ImportError:
        _diskcache = None
        HAS_DISKCACHE = False


if _diskcache is not None:

    class _SafeJSONDisk(_diskcache.Disk):  # type: ignore[misc]
        """Pickle-free diskcache Disk backend using deterministic orjson UTF-8 bytes."""

        _JSON_TAG = "__soclens_orjson__:"
        _TUPLE_TAG = "__soclens_orjson_tuple__:"

        def store(self, value: Any, read: bool, key: Any = None) -> tuple[Any, ...]:
            if read:
                return super().store(value, read, key=key)
            if isinstance(value, (bytes, bytearray, memoryview)):
                return super().store(bytes(value), False, key=key)
            if value is None or isinstance(value, (bool, int, float, str)):
                return super().store(value, False, key=key)
            if isinstance(value, tuple):
                encoded = self._TUPLE_TAG + fast_json_dumps(list(value))
                return super().store(encoded, False, key=key)
            encoded = self._JSON_TAG + fast_json_dumps(value)
            return super().store(encoded, False, key=key)

        def fetch(self, mode: int, filename: Any, value: Any, read: bool) -> Any:
            if mode == getattr(_diskcache, "MODE_PICKLE", 4):
                raise ValueError("Pickle deserialization is disabled in TTLDiskCache")
            raw = super().fetch(mode, filename, value, read)
            if isinstance(raw, str):
                if raw.startswith(self._TUPLE_TAG):
                    return tuple(fast_json_loads(raw[len(self._TUPLE_TAG) :]))
                if raw.startswith(self._JSON_TAG):
                    return fast_json_loads(raw[len(self._JSON_TAG) :])
            return raw

else:
    _SafeJSONDisk = None  # type: ignore[assignment,misc]


class TTLDiskCache:
    """Thread-safe TTL cache backed by ``diskcache.Cache`` (SQLite WAL + pickle-free SafeJSONDisk) with RAM fallback."""

    def __init__(
        self,
        directory: Path | str | None,
        *,
        size_limit_bytes: int = 64 * 1024 * 1024,
        max_memory_items: int = 1024,
    ) -> None:
        self._dir = Path(directory).expanduser() if directory is not None else None
        self._size_limit = max(1024 * 1024, int(size_limit_bytes))
        self._max_mem = max(64, int(max_memory_items))
        self._lock = threading.Lock()
        self._dc: Any = None
        self._dc_failed = False
        self._mem: dict[str, tuple[float, Any]] = {}

    def _ensure_diskcache(self) -> Any:
        if _diskcache is None or self._dir is None or self._dc_failed:
            return None
        if self._dc is not None:
            return self._dc
        with self._lock:
            if self._dc is not None or self._dc_failed:
                return self._dc
            try:
                self._dir.mkdir(parents=True, exist_ok=True)
                cache_kwargs: dict[str, Any] = {
                    "size_limit": self._size_limit,
                    "eviction_policy": "least-recently-stored",
                }
                if _SafeJSONDisk is not None:
                    cache_kwargs["disk"] = _SafeJSONDisk
                self._dc = _diskcache.Cache(str(self._dir), **cache_kwargs)
            except Exception as exc:
                self._dc_failed = True
                logger.debug("Falling back to in-memory TTL cache for %s: %s", self._dir, exc)
                self._dc = None
            return self._dc

    def get(self, key: str, default: Any = None) -> Any:
        dc = self._ensure_diskcache()
        if dc is not None:
            try:
                return dc.get(key, default=default)
            except Exception:
                pass
        now = time.monotonic()
        with self._lock:
            item = self._mem.get(key)
            if item is None:
                return default
            exp, val = item
            if exp < now:
                self._mem.pop(key, None)
                return default
            return val

    def set(self, key: str, value: Any, *, ttl_seconds: float = 900.0) -> None:
        if ttl_seconds <= 0:
            return
        dc = self._ensure_diskcache()
        if dc is not None:
            try:
                dc.set(key, value, expire=float(ttl_seconds))
                return
            except Exception:
                pass
        exp = time.monotonic() + float(ttl_seconds)
        with self._lock:
            if len(self._mem) >= self._max_mem:
                oldest_key = next(iter(self._mem))
                self._mem.pop(oldest_key, None)
            self._mem[key] = (exp, value)

    def clear(self) -> None:
        dc = self._ensure_diskcache()
        if dc is not None:
            try:
                dc.clear()
            except Exception:
                pass
        with self._lock:
            self._mem.clear()

    def close(self) -> None:
        with self._lock:
            dc = self._dc
            self._dc = None
            self._mem.clear()
        if dc is not None:
            try:
                dc.close()
            except Exception:
                pass


_DISK_CACHES_LOCK = threading.Lock()
_DISK_CACHES: dict[str, TTLDiskCache] = {}


def get_ttl_disk_cache(
    directory: Path | str | None,
    *,
    size_limit_bytes: int = 64 * 1024 * 1024,
) -> TTLDiskCache:
    """Return a shared ``TTLDiskCache`` instance keyed by resolved directory path."""
    if directory is None:
        return TTLDiskCache(None, size_limit_bytes=size_limit_bytes)
    resolved = str(Path(directory).expanduser().resolve())
    with _DISK_CACHES_LOCK:
        existing = _DISK_CACHES.get(resolved)
        if existing is not None:
            return existing
        created = TTLDiskCache(resolved, size_limit_bytes=size_limit_bytes)
        _DISK_CACHES[resolved] = created
        return created


# ---------------------------------------------------------------------------
# 4. Resilient Cached Timestamp Parsing (python-dateutil -> fromisoformat)
# ---------------------------------------------------------------------------
try:
    from dateutil import parser as _dateutil_parser  # type: ignore[import-untyped]

    HAS_DATEUTIL = True
except ImportError:
    _dateutil_parser = None
    HAS_DATEUTIL = False

_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


@functools.lru_cache(maxsize=4096)
def parse_flexible_datetime(raw: str) -> tuple[datetime, bool] | None:
    """Parse ISO-8601, Splunk, or RFC-2822 timestamps into ``(aware_dt, has_time)`` with LRU caching."""
    clean = raw.strip()
    if not clean or len(clean) > 96:
        return None
    if _DATE_ONLY_RE.fullmatch(clean):
        try:
            return datetime.fromisoformat(clean).replace(tzinfo=UTC), False
        except ValueError:
            return None

    norm = clean[:-1] + "+00:00" if clean.endswith(("Z", "z")) else clean
    try:
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt, True
    except ValueError:
        pass

    if _dateutil_parser is not None:
        try:
            dt = _dateutil_parser.isoparse(clean)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt, True
        except (ValueError, TypeError, OverflowError):
            pass
        # Guard against parsing bare numbers/words as dates
        if any(sep in clean for sep in ("-", "/", "T", ":")):
            try:
                dt = _dateutil_parser.parse(clean)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=UTC)
                return dt, True
            except (ValueError, TypeError, OverflowError):
                pass
    return None


def parse_http_retry_after(headers: Mapping[str, Any] | None, *, max_wait: float = 60.0) -> float | None:
    """Parse ``Retry-After`` or ``X-Rate-Limit-Reset-After`` (seconds or HTTP-date) bounded to ``max_wait``."""
    if not headers:
        return None
    raw_val: Any = None
    for k in ("Retry-After", "retry-after", "X-Rate-Limit-Reset-After", "x-rate-limit-reset-after"):
        if k in headers and headers[k] is not None:
            raw_val = headers[k]
            break
    if raw_val is None:
        return None
    text = str(raw_val).strip()
    if not text:
        return None
    try:
        secs = float(text)
        if secs >= 0:
            return min(secs, max_wait)
    except ValueError:
        pass
    try:
        parsed_dt = email.utils.parsedate_to_datetime(text)
        if parsed_dt.tzinfo is None:
            parsed_dt = parsed_dt.replace(tzinfo=UTC)
        delta = (parsed_dt - datetime.now(UTC)).total_seconds()
        return min(max(0.0, delta), max_wait)
    except (TypeError, ValueError, OverflowError):
        return None


# ---------------------------------------------------------------------------
# 5. Jittered Exponential Backoff & Tenacity Support
# ---------------------------------------------------------------------------
_tenacity: Any = None
try:
    import tenacity as _tenacity  # type: ignore[import-not-found,no-redef]

    HAS_TENACITY = True
except ImportError:
    _tenacity = None
    HAS_TENACITY = False


def compute_retry_delay(
    backoff_base: float,
    attempt: int,
    *,
    headers: Mapping[str, Any] | None = None,
    max_delay: float = 60.0,
    jitter: bool = True,
) -> float:
    """Compute retry wait honoring ``Retry-After`` headers plus bounded exponential backoff with jitter."""
    header_delay = parse_http_retry_after(headers, max_wait=max_delay)
    if header_delay is not None and header_delay > 0:
        return header_delay
    if backoff_base <= 0:
        return 0.0
    exp_delay = min(float(backoff_base) * (2 ** max(0, int(attempt))), max_delay)
    if not jitter:
        return exp_delay
    return min(max_delay, exp_delay * random.uniform(0.8, 1.2))


def sleep_with_cancel(delay: float, stop_event: threading.Event | None = None) -> bool:
    """Wait ``delay`` seconds cooperatively; returns ``True`` immediately if ``stop_event`` is set."""
    if delay <= 0:
        return bool(stop_event is not None and stop_event.is_set())
    if stop_event is None:
        time.sleep(delay)
        return False
    return bool(stop_event.wait(delay))


# ---------------------------------------------------------------------------
# 6. Compiled C jq Evaluator (jq -> graceful None fallback)
# ---------------------------------------------------------------------------
_jq: Any = None
try:
    import jq as _jq  # type: ignore[import-not-found,import-untyped,no-redef]

    HAS_JQ = True
except ImportError:
    _jq = None
    HAS_JQ = False


@functools.lru_cache(maxsize=128)
def _compile_jq(expr: str) -> Any:
    if _jq is None:
        raise RuntimeError("jq package is not installed")
    return _jq.compile(expr)


def eval_jq_query(expr: str, data: Any, *, max_results: int = 200) -> list[Any]:
    """Evaluate a compiled C ``jq`` expression against ``data`` (cached program)."""
    prog = _compile_jq(expr)
    out: list[Any] = []
    for idx, item in enumerate(prog.input_value(data)):
        if idx >= max_results:
            break
        out.append(item)
    return out


# ---------------------------------------------------------------------------
# 7. Optional In-Process Keyring Bridge & HTTP/2 Detection
# ---------------------------------------------------------------------------
_keyring: Any = None
try:
    import keyring as _keyring  # type: ignore[import-not-found,no-redef]

    HAS_KEYRING = True
except ImportError:
    _keyring = None
    HAS_KEYRING = False

try:
    import h2 as _h2  # type: ignore[import-not-found]  # noqa: F401

    HAS_HTTP2 = True
except ImportError:
    HAS_HTTP2 = False


def keyring_get_secret(service: str, account: str) -> str | None:
    """Read a secret from the OS native keyring via ``keyring`` when installed."""
    if _keyring is None:
        return None
    try:
        val = _keyring.get_password(service, account)
        return str(val) if val else None
    except Exception:
        return None


def keyring_set_secret(service: str, account: str, secret: str) -> bool:
    """Store a secret in the OS native keyring via ``keyring`` when installed."""
    if _keyring is None:
        return False
    try:
        _keyring.set_password(service, account, secret)
        return True
    except Exception:
        return False


def keyring_delete_secret(service: str, account: str) -> bool:
    """Delete a secret from the OS native keyring via ``keyring`` when installed."""
    if _keyring is None:
        return False
    try:
        _keyring.delete_password(service, account)
        return True
    except Exception:
        return False


def describe_perf_backends() -> dict[str, bool]:
    """Return availability map of compiled/accelerated runtime packages."""
    return {
        "google_re2": HAS_RE2,
        "diskcache": HAS_DISKCACHE,
        "python_dateutil": HAS_DATEUTIL,
        "jq": HAS_JQ,
        "httpx": True,
        "http2": HAS_HTTP2,
        "orjson": HAS_ORJSON,
        "tenacity": HAS_TENACITY,
        "keyring": HAS_KEYRING,
        "pickle_free_disk_cache": True,
    }


__all__ = [
    "HAS_DATEUTIL",
    "HAS_DISKCACHE",
    "HAS_HTTP2",
    "HAS_JQ",
    "HAS_KEYRING",
    "HAS_ORJSON",
    "HAS_RE2",
    "HAS_TENACITY",
    "TTLDiskCache",
    "cached_user_regex",
    "compile_fast_regex",
    "compute_retry_delay",
    "describe_perf_backends",
    "eval_jq_query",
    "fast_json_dumps",
    "fast_json_dumps_bytes",
    "fast_json_loads",
    "get_ttl_disk_cache",
    "keyring_delete_secret",
    "keyring_get_secret",
    "keyring_set_secret",
    "parse_flexible_datetime",
    "parse_http_retry_after",
    "sleep_with_cancel",
]
