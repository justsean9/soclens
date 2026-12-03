"""Thread-safe logging handler, source classifier, and ring-buffer log store."""

from __future__ import annotations

import logging
import re
import threading
import weakref
from collections import deque
from collections.abc import Callable, MutableMapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import structlog

from soclens.agent.audit import redact_sensitive_data

MAX_LOG_ENTRIES = 5000

LOG_SOURCE_OPTIONS: tuple[tuple[str, str], ...] = (
    ("All Sources", "all"),
    ("Cache / Preload", "cache"),
    ("API Access", "api_access"),
    ("RF API", "api"),
    ("Splunk & ES", "splunk"),
    ("SentinelOne", "sentinelone"),
    ("Research", "research"),
    ("Brand Sync", "brand_sync"),
    ("Watchlists", "watchlists"),
    ("Sigma", "sigma"),
    ("Local LLM", "llm"),
    ("Secrets & Settings", "secrets"),
    ("Web UI", "web"),
    ("Application", "app"),
    ("System / Stdio", "system"),
)

LOG_LEVEL_OPTIONS: tuple[tuple[str, str], ...] = (
    ("Level: ALL", "ALL"),
    ("Level: DEBUG+", "DEBUG"),
    ("Level: DEBUG Only", "DEBUG_ONLY"),
    ("Level: INFO+", "INFO"),
    ("Level: WARN+", "WARNING"),
    ("Level: ERROR", "ERROR"),
)

LOG_LEVEL_RANK: dict[str, int] = {
    "ALL": 0,
    "DEBUG": 10,
    "DEBUG_ONLY": 10,
    "INFO": 20,
    "WARNING": 30,
    "ERROR": 40,
}

_SECRET_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(X-RFToken|Authorization|ApiToken|apikey)\s*[:=]\s*([^\s,;'\"]+)"), r"\1: <REDACTED>"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer <REDACTED>"),
    (re.compile(r"(?i)\b(password|passwd|api_token|api_key|secret)\s*=\s*([^\s,;'\"]+)"), r"\1=<REDACTED>"),
    (re.compile(r"(?im)(?<![A-Za-z0-9_-])((?:set[-_])?cookie[ \t]*[:=][ \t]*)([^\r\n]+)"), r"\1<REDACTED>"),
    (re.compile(r"(?i)vault://[^\s\"']+"), "********"),
)


def _redact_log_text(text: str) -> str:
    if not text:
        return ""
    out = str(redact_sensitive_data(text, preserve_env_var_refs=True))
    for pat, repl in _SECRET_REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


_BRAND_SYNC_MESSAGE_CUES: tuple[str, ...] = (
    "processing ",
    "skipping ignored domain",
    "cross-domain redirect",
    "successfully downloaded and hashed",
    "duplicate sha-256",
    "sync summary",
    "brand image",
    "ignored hashes",
    "extracting domains from watchlist",
    "would add image hash",
    "would remove stale image hash",
    "delta calculated",
    "watchlist currently contains",
    "added entity",
    "removed entity",
)


@dataclass(frozen=True)
class LogEntry:
    """Single immutable log entry stored by the application log buffer."""

    timestamp: str
    level: str
    source: str
    logger_name: str
    message: str
    created_utc: datetime | None = None
    search_blob: str = ""
    context: dict[str, Any] = field(default_factory=dict)


_SENSITIVE_CTX_KEY_RE = re.compile(
    r"(?:^|_)(?:secret|token|password|passphrase|api_key|authorization)(?:$|_)",
    re.IGNORECASE,
)


def _redact_structlog_event(
    _logger: Any, _method_name: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    """Redact sensitive values in structlog event dictionaries before emission."""
    out: dict[str, Any] = {}
    for k, v in event_dict.items():
        if _SENSITIVE_CTX_KEY_RE.search(str(k)):
            out[k] = "<REDACTED>"
        elif isinstance(v, str):
            out[k] = _redact_log_text(v)
        else:
            out[k] = redact_sensitive_data(v, preserve_env_var_refs=True)
    return out


def configure_structlog() -> None:
    """Configure structlog with contextvars merging, secret redaction, and stdlib bridge."""
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.stdlib.add_log_level,
            structlog.stdlib.add_logger_name,
            _redact_structlog_event,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )


configure_structlog()


def get_structured_logger(name: str = "soclens") -> Any:
    """Return a configured structlog bound logger."""
    return structlog.get_logger(name)


def bind_log_context(**kwargs: Any) -> None:
    """Bind correlation keys (request_id, analyst_id, run_id, connector, event_key) to contextvars."""
    cleaned = {k: v for k, v in kwargs.items() if v is not None}
    if cleaned:
        structlog.contextvars.bind_contextvars(**cleaned)


def unbind_log_context(*keys: str) -> None:
    """Unbind specific keys from structlog contextvars."""
    if keys:
        structlog.contextvars.unbind_contextvars(*keys)


def clear_log_context() -> None:
    """Clear all bound structlog contextvars for the current task/thread."""
    structlog.contextvars.clear_contextvars()


def get_bound_log_context() -> dict[str, Any]:
    """Return redacted snapshot of currently bound structlog contextvars."""
    ctx = dict(structlog.contextvars.get_contextvars())
    return {
        k: (
            "<REDACTED>"
            if _SENSITIVE_CTX_KEY_RE.search(str(k))
            else (_redact_log_text(v) if isinstance(v, str) else redact_sensitive_data(v, preserve_env_var_refs=True))
        )
        for k, v in ctx.items()
    }


def _canonical_level(level: str | int) -> str:
    if isinstance(level, int):
        if level >= logging.ERROR:
            return "ERROR"
        if level >= logging.WARNING:
            return "WARNING"
        if level >= logging.INFO:
            return "INFO"
        return "DEBUG"
    upper = level.strip().upper()
    if upper in ("CRITICAL", "FATAL", "ERROR", "ERR"):
        return "ERROR"
    if upper in ("WARNING", "WARN"):
        return "WARNING"
    if upper in ("DEBUG", "TRACE"):
        return "DEBUG"
    return "INFO"


def source_matches_filter(entry_source: str, filter_source: str) -> bool:
    """Return True when ``entry_source`` matches the active ``filter_source`` selection."""
    if not filter_source or filter_source == "all":
        return True
    if filter_source == "secrets":
        return entry_source in {"secrets", "settings"}
    return entry_source == filter_source


def classify_log_source(
    logger_name: str,
    message: str = "",
    *,
    default_source: str = "system",
    active_source: str | None = None,
    brand_sync_active: bool = False,
) -> str:
    """Classify a logger name or print line into a canonical application log source."""
    lname = logger_name.strip().lower()
    if (
        lname.startswith("soclens.events")
        or "alertpreloader" in lname
        or "alert_cache" in lname
    ):
        return "cache"
    if lname.startswith("soclens.platform.api_access") or "apiaccess" in lname or "api_access" in lname:
        return "api_access"
    if lname.startswith("soclens.connectors.sentinelone") or "sentinelone" in lname:
        return "sentinelone"
    if (
        lname.startswith("soclens.secret_stores")
        or lname.startswith("soclens.core_config.settings")
        or lname in {"secrets", "settings"}
    ):
        return "secrets"
    if lname.startswith("soclens.llm_runtime") or "localllm" in lname:
        return "llm"
    if lname.startswith("soclens.logos") or "brand_sync" in lname or "brand_logos" in lname:
        return "brand_sync"
    if lname.startswith("soclens.intel_engines.research") or lname == "research":
        return "research"
    if lname.startswith("soclens.connectors.recorded_future"):
        return "api"
    if lname.startswith("soclens.connectors.recorded_future.watchlist") or lname == "watchlists":
        return "watchlists"
    if lname.startswith("soclens.intel_engines.sigma") or lname == "sigma":
        return "sigma"
    if (
        lname.startswith("soclens.connectors.splunk")
        or lname.startswith("soclens.ops.bundler")
        or "splunk" in lname
    ):
        return "splunk"
    if lname.startswith("soclens.web") or "uvicorn" in lname or lname == "web":
        return "web"

    msg_lower = message.lower()
    if active_source:
        return active_source
    if brand_sync_active or any(cue in msg_lower for cue in _BRAND_SYNC_MESSAGE_CUES):
        return "brand_sync"

    if lname in ("stdout", "stderr", "warnings", "root", ""):
        return default_source

    if lname.startswith("soclens"):
        return default_source if default_source != "system" else "app"

    return default_source


def infer_print_level(message: str, *, stderr: bool = False) -> str:
    """Infer a canonical log level from captured stdout/stderr output."""
    stripped = message.lstrip()
    upper = stripped.upper()
    if stderr or stripped.startswith("[-]") or upper.startswith("[ERROR]"):
        return "ERROR"
    if (
        stripped.startswith("[!]")
        or upper.startswith("[WARNING]")
        or stripped.startswith("Warning:")
    ):
        return "WARNING"
    return "INFO"


class AppLogStore:
    """Thread-safe bounded ring buffer of log entries with lock-free listener notifications."""

    def __init__(self, maxlen: int = MAX_LOG_ENTRIES) -> None:
        self._entries: deque[LogEntry] = deque(maxlen=maxlen)
        self._lock = threading.RLock()
        self._file_lock = threading.Lock()
        self._file_sink_path: Path | None = None
        self._file_sink_max_bytes: int = 2_000_000
        self._file_fh: Any = None
        self._file_bytes: int = 0
        self._on_entry: Callable[[LogEntry], None] | None = None
        self._total_count = 0
        self._warning_count = 0
        self._error_count = 0

    def _close_file_fh_locked(self) -> None:
        fh = self._file_fh
        self._file_fh = None
        self._file_bytes = 0
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass

    def close(self) -> None:
        """Close the persistent debug log file handle if open."""
        with self._file_lock:
            self._close_file_fh_locked()

    def set_file_sink(self, path: Path | str | None, *, max_bytes: int = 2_000_000) -> None:
        """Configure a rotating persistent debug log file sink (with secret redaction)."""
        with self._file_lock:
            self._close_file_fh_locked()
            self._file_sink_path = Path(path) if path is not None else None
            self._file_sink_max_bytes = max(10_000, int(max_bytes))

    def _write_file_sink(self, entry: LogEntry) -> None:
        with self._file_lock:
            path = self._file_sink_path
            max_bytes = self._file_sink_max_bytes
            if path is None:
                return
            try:
                if self._file_fh is not None and self._file_bytes >= max_bytes:
                    self._close_file_fh_locked()
                    backup = path.with_name(f"{path.name}.1")
                    try:
                        if backup.is_file():
                            backup.unlink()
                    except OSError:
                        pass
                    if path.is_file():
                        path.replace(backup)
                elif self._file_fh is None and path.is_file():
                    cur_sz = path.stat().st_size
                    if cur_sz >= max_bytes:
                        backup = path.with_name(f"{path.name}.1")
                        try:
                            if backup.is_file():
                                backup.unlink()
                        except OSError:
                            pass
                        path.replace(backup)
                        self._file_bytes = 0
                    else:
                        self._file_bytes = cur_sz

                if self._file_fh is None or getattr(self._file_fh, "closed", False):
                    self._file_fh = None
                    path.parent.mkdir(parents=True, exist_ok=True)
                    self._file_fh = path.open("a", encoding="utf-8")

                ts_utc = (
                    entry.created_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
                    if entry.created_utc is not None
                    else entry.timestamp
                )
                tag = (
                    f"{entry.source}|{entry.logger_name}"
                    if entry.logger_name and entry.logger_name != entry.source
                    else entry.source
                )
                line = f"{ts_utc} [{entry.level}] [{tag}] {entry.message}\n"
                self._file_fh.write(line)
                self._file_fh.flush()
                self._file_bytes += len(line.encode("utf-8", errors="replace"))
            except (OSError, ValueError):
                self._close_file_fh_locked()

    def set_on_entry(self, callback: Callable[[LogEntry], None] | None) -> None:
        """Register or clear the callback invoked whenever a new entry is appended."""
        with self._lock:
            self._on_entry = callback

    def append(self, entry: LogEntry) -> LogEntry:
        """Append a ``LogEntry`` (redacted once on ingestion) and notify any listener outside lock."""
        norm_level = _canonical_level(entry.level)
        created_utc = entry.created_utc or datetime.now(UTC)
        safe_message = _redact_log_text(entry.message)
        safe_logger = _redact_log_text(entry.logger_name or "app")
        normalized = LogEntry(
            timestamp=entry.timestamp or created_utc.strftime("%H:%M:%S"),
            level=norm_level,
            source=entry.source or "system",
            logger_name=safe_logger,
            message=safe_message,
            created_utc=created_utc,
            search_blob=f"{safe_logger.lower()}\n{safe_message.lower()}",
            context=dict(entry.context) if entry.context else get_bound_log_context(),
        )
        with self._lock:
            self._entries.append(normalized)
            self._total_count += 1
            if norm_level == "WARNING":
                self._warning_count += 1
            elif norm_level == "ERROR":
                self._error_count += 1
            cb = self._on_entry

        self._write_file_sink(normalized)
        if cb is not None:
            try:
                cb(normalized)
            except Exception:
                pass
        return normalized

    def snapshot(self) -> list[LogEntry]:
        """Return a thread-safe shallow copy of buffered log entries."""
        with self._lock:
            return list(self._entries)

    def counts(self) -> tuple[int, int, int]:
        """Return ``(buffered_count, warning_count, error_count)``."""
        with self._lock:
            return len(self._entries), self._warning_count, self._error_count

    def clear(self) -> None:
        """Clear all stored log entries and reset counters."""
        with self._lock:
            self._entries.clear()
            self._total_count = 0
            self._warning_count = 0
            self._error_count = 0


class AppLogHandler(logging.Handler):
    """Non-blocking ``logging.Handler`` routing formatted records into ``AppLogStore``."""

    def __init__(
        self,
        store: AppLogStore,
        *,
        ignore_prefixes: tuple[str, ...] = (),
        min_level: int = logging.NOTSET,
        active_source_fn: Callable[[], str | None] | None = None,
        weak_store: bool = False,
    ) -> None:
        super().__init__(level=min_level)
        self._store: AppLogStore | None = None if weak_store else store
        self._store_ref: weakref.ref[AppLogStore] | None = (
            weakref.ref(store) if weak_store else None
        )
        self._ignore_prefixes = ignore_prefixes
        self._min_level = min_level
        self._active_source_fn = active_source_fn
        self._exc_formatter = logging.Formatter()

    def emit(self, record: logging.LogRecord) -> None:
        """Forward a Python logging record to ``AppLogStore`` safely."""
        try:
            store = self._store_ref() if self._store_ref is not None else self._store
            if store is None:
                return
            for prefix in self._ignore_prefixes:
                if record.name == prefix or record.name.startswith(f"{prefix}."):
                    return
            if record.levelno < self._min_level:
                return

            msg = record.getMessage()
            if record.exc_info:
                exc_text = record.exc_text or self._exc_formatter.formatException(record.exc_info)
                if exc_text:
                    msg = f"{msg}\n{exc_text}" if msg else exc_text
            if record.stack_info:
                msg = f"{msg}\n{record.stack_info}" if msg else str(record.stack_info)

            if not msg.strip():
                return

            active_source = self._active_source_fn() if self._active_source_fn else None
            source = classify_log_source(
                record.name,
                msg,
                default_source="system",
                active_source=active_source,
                brand_sync_active=(active_source == "brand_sync"),
            )
            created_utc = datetime.fromtimestamp(record.created, tz=UTC)
            timestamp = created_utc.strftime("%H:%M:%S")
            bound_ctx = get_bound_log_context()
            store.append(
                LogEntry(
                    timestamp=timestamp,
                    level=_canonical_level(record.levelno),
                    source=source,
                    logger_name=record.name or "root",
                    message=msg,
                    created_utc=created_utc,
                    context=bound_ctx,
                )
            )
        except Exception:
            return
