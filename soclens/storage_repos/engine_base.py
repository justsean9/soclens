"""DatabaseConfig, SQLAlchemy engine factory, and StorageEngineBase transaction primitives."""

from __future__ import annotations

import contextlib
import getpass
import json
import logging
import os
import random
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import quote, quote_plus

from sqlalchemy import (
    Table,
    create_engine,
    event,
    inspect,
    text,
)
from sqlalchemy.dialects import postgresql as pg_dialect
from sqlalchemy.dialects import sqlite as sqlite_dialect
from sqlalchemy.engine import URL, Engine, make_url
from sqlalchemy.exc import DisconnectionError, IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from soclens.agent.audit import redact_sensitive_data
from soclens.core_config.config import get_workspace_dir
from soclens.platform.identity import resolve_analyst_identity
from soclens.storage_repos.migrations import (
    PostgresSyncListener,
    emit_postgres_sync_notify,
    ensure_composite_pks_and_indexes,
    list_applied_migrations,
    run_schema_migrations,
)
from soclens.storage_repos.tables import (
    _BACKEND_ALIASES,
    _CIDR_RE,
    _CVE_RE,
    _DOMAIN_RE,
    _IPV4_RE,
    _NON_DOMAIN_TLDS,
    _SHA256_RE,
    DEFAULT_RETENTION_DAYS,
    METADATA,
    schema_migrations_table,
)

_PyList = list
_T = TypeVar("_T")
logger = logging.getLogger("soclens.storage_repos")

def _safe_getuser() -> str:
    try:
        return getpass.getuser() or "analyst"
    except Exception:
        return "analyst"


def _safe_hostname() -> str:
    try:
        return socket.gethostname() or "default-workstation"
    except Exception:
        return "default-workstation"


def _resolve_default_profile() -> str:
    env_prof = (os.environ.get("SOCLENS_PROFILE") or "").strip()
    if env_prof:
        return env_prof
    try:
        from soclens.core_config.settings import get_active_profile_name

        return get_active_profile_name() or "default"
    except Exception:
        return "default"


def _mask_dsn(raw_dsn: str | None) -> str:
    if not raw_dsn:
        return ""
    try:
        parsed = make_url(raw_dsn)
        return parsed.render_as_string(hide_password=True)
    except Exception:
        return str(redact_sensitive_data(raw_dsn))


def _sanitize_db_error(exc: BaseException | str, cfg: DatabaseConfig | None = None) -> str:
    text_err = str(exc or "Database connection error.")
    secrets_to_scrub: list[str] = []
    if cfg is not None:
        if cfg.password:
            secrets_to_scrub.extend(
                [cfg.password, quote(cfg.password, safe=""), quote_plus(cfg.password)]
            )
        if cfg.dsn:
            try:
                parsed = make_url(cfg.dsn)
                if parsed.password:
                    secrets_to_scrub.extend(
                        [
                            parsed.password,
                            quote(parsed.password, safe=""),
                            quote_plus(parsed.password),
                        ]
                    )
            except Exception:
                pass
    for sec in secrets_to_scrub:
        if sec:
            text_err = text_err.replace(sec, "<REDACTED>")
    return str(redact_sensitive_data(text_err))


def _escape_like_pattern(value: str, escape_char: str = "|") -> str:
    return (
        value.replace(escape_char, escape_char * 2)
        .replace("%", f"{escape_char}%")
        .replace("_", f"{escape_char}_")
    )


def _parse_timestamp_epoch(raw: Any, *, fallback: float) -> float:
    if isinstance(raw, datetime):
        dt = raw if raw.tzinfo is not None else raw.replace(tzinfo=UTC)
        ts_val = dt.timestamp()
        return ts_val if ts_val > 0 else fallback
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        val = float(raw)
        if val > 1e12:
            val /= 1000.0
        return val if val > 0 else fallback
    if isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned:
            return fallback
        try:
            num = float(cleaned)
            if num > 1e12:
                num /= 1000.0
            return num if num > 0 else fallback
        except ValueError:
            pass
        iso = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
        try:
            dt = datetime.fromisoformat(iso)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt.timestamp()
        except ValueError:
            return fallback
    return fallback


def _json_dumps_safe(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_json_list_safe(raw: Any) -> _PyList[Any]:
    if isinstance(raw, list):
        return list(raw)
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return []
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                return parsed
        except ValueError:
            return []
    return []


def _flatten_search_strings(value: Any, *, _depth: int = 0) -> list[str]:
    if _depth > 8 or value is None:
        return []
    if isinstance(value, bool):
        return []
    if isinstance(value, (int, float)):
        return [str(value)]
    if isinstance(value, str):
        stripped = value.strip()
        return [stripped] if stripped else []
    if isinstance(value, Mapping):
        parts: list[str] = []
        for k, v in value.items():
            key_str = str(k).strip()
            if key_str:
                parts.append(key_str)
            parts.extend(_flatten_search_strings(v, _depth=_depth + 1))
        return parts
    if isinstance(value, (list, tuple, set)):
        parts = []
        for item in value:
            parts.extend(_flatten_search_strings(item, _depth=_depth + 1))
        return parts
    return [str(value)]


def _extract_iocs_from_value(
    value: Any,
    *,
    _depth: int = 0,
    _key_hint: str = "",
) -> list[tuple[str, str]]:
    """Extract ``[(indicator_raw, indicator_type), ...]`` deterministically."""
    if _depth > 8 or value is None:
        return []
    found: list[tuple[str, str]] = []
    if isinstance(value, str):
        text_val = value.strip()
        if not text_val:
            return []
        for cidr in _CIDR_RE.findall(text_val):
            found.append((cidr, "cidr"))
        for ip in _IPV4_RE.findall(text_val):
            found.append((ip, "ip"))
        for cve in _CVE_RE.findall(text_val):
            found.append((cve.upper(), "cve"))
        for sha256 in _SHA256_RE.findall(text_val):
            found.append((sha256.lower(), "hash"))
        low_hint = _key_hint.lower()
        if any(tok in low_hint for tok in ("domain", "host", "dest", "entity", "name", "url")):
            for dom in _DOMAIN_RE.findall(text_val):
                tld = dom.rsplit(".", 1)[-1].lower()
                if tld not in _NON_DOMAIN_TLDS:
                    found.append((dom.lower(), "domain"))
        return found
    if isinstance(value, Mapping):
        for raw_k, raw_v in value.items():
            found.extend(_extract_iocs_from_value(raw_v, _depth=_depth + 1, _key_hint=str(raw_k)))
        return found
    if isinstance(value, (list, tuple, set)):
        for item in value:
            found.extend(_extract_iocs_from_value(item, _depth=_depth + 1, _key_hint=_key_hint))
        return found
    return []


def _dedupe_iocs(pairs: Sequence[tuple[str, str]]) -> list[tuple[str, str]]:
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str]] = []
    for raw, kind in pairs:
        norm = raw.strip().lower()
        if not norm:
            continue
        key = (norm, kind)
        if key not in seen:
            seen.add(key)
            out.append((raw.strip(), kind))
    return out


# ---------------------------------------------------------------------------
# Configuration & Connection Builder
# ---------------------------------------------------------------------------


@dataclass
class DatabaseConfig:
    """Multi-dialect database configuration (credentials masked in ``repr``)."""

    backend: str = ""
    sqlite_path: Path | str | None = None
    dsn: str | None = None
    host: str = ""
    port: int | None = None
    database: str = ""
    username: str = ""
    password: str = field(default="", repr=False)
    ssl_mode: str = ""
    ssl_ca: str | None = None
    ssl_cert: str | None = None
    ssl_key: str | None = None
    pool_size: int = 5
    max_overflow: int = 10
    pool_timeout: float = 30.0
    pool_recycle: int = 1800
    retention_days: int = DEFAULT_RETENTION_DAYS
    workstation_id: str = ""
    profile_name: str = ""
    analyst_id: str = ""

    def __post_init__(self) -> None:
        raw_backend_in = str(self.backend or "").strip().lower()
        raw_dsn = str(self.dsn).strip() if self.dsn is not None else ""
        if raw_backend_in:
            normalized_backend = _BACKEND_ALIASES.get(raw_backend_in)
            if normalized_backend is None:
                raise ValueError(
                    f"Unsupported database backend {raw_backend_in!r}. "
                    "Expected sqlite, postgres, mysql, or custom."
                )
            self.backend = normalized_backend
        elif raw_dsn:
            low_dsn = raw_dsn.lower()
            if low_dsn.startswith(("postgresql", "postgres")):
                self.backend = "postgres"
            elif low_dsn.startswith(("mysql", "mariadb")):
                self.backend = "mysql"
            elif low_dsn.startswith("sqlite"):
                self.backend = "sqlite"
            else:
                self.backend = "custom"
        else:
            self.backend = "sqlite"

        if self.sqlite_path is None or not str(self.sqlite_path).strip():
            resolved_sqlite = get_workspace_dir() / ".soclens_cache" / "soclens.db"
        else:
            raw_sp = str(self.sqlite_path).strip()
            resolved_sqlite = (
                Path(raw_sp) if raw_sp == ":memory:" else Path(raw_sp).expanduser()
            )
        self.sqlite_path = resolved_sqlite

        self.host = str(self.host or "").strip()
        if self.port is not None:
            if isinstance(self.port, bool):
                raise ValueError("Database port must be an integer.")
            self.port = int(self.port)
            if self.port <= 0 or self.port > 65535:
                raise ValueError(f"Database port out of range: {self.port}")
        self.database = str(self.database or "").strip()
        self.username = str(self.username or "").strip()
        self.password = "" if self.password is None else str(self.password)

        self.ssl_mode = str(self.ssl_mode or "").strip().lower()
        self.ssl_ca = str(self.ssl_ca).strip() if self.ssl_ca and str(self.ssl_ca).strip() else None
        self.ssl_cert = (
            str(self.ssl_cert).strip() if self.ssl_cert and str(self.ssl_cert).strip() else None
        )
        self.ssl_key = (
            str(self.ssl_key).strip() if self.ssl_key and str(self.ssl_key).strip() else None
        )

        self.pool_size = max(1, int(self.pool_size))
        self.max_overflow = max(0, int(self.max_overflow))
        self.pool_timeout = max(1.0, float(self.pool_timeout))
        self.pool_recycle = max(30, int(self.pool_recycle))
        self.retention_days = int(self.retention_days)

        self.workstation_id = (
            str(self.workstation_id or "").strip()
            or (os.environ.get("SOCLENS_WORKSTATION_ID") or "").strip()
            or _safe_hostname()
        )
        self.profile_name = (
            str(self.profile_name or "").strip()
            or _resolve_default_profile()
        )
        self.analyst_id = (
            str(self.analyst_id or "").strip()
            or (os.environ.get("SOCLENS_ANALYST_ID") or "").strip()
            or str(resolve_analyst_identity().get("auto_detected_id") or "")
            or _safe_getuser()
        )

        if self.backend == "custom":
            if not raw_dsn:
                raise ValueError("Custom database backend requires a non-empty SQLAlchemy DSN.")
            self.dsn = raw_dsn
        elif raw_dsn:
            self.dsn = self._normalize_driver_dsn(raw_dsn)
            if raw_backend_in:
                try:
                    dsn_backend = make_url(self.dsn).get_backend_name().strip().lower()
                except Exception as exc:
                    raise ValueError(
                        f"Invalid database DSN: {_sanitize_db_error(exc, self)}"
                    ) from exc
                if dsn_backend in {"postgresql", "postgres"}:
                    dsn_dialect = "postgres"
                elif dsn_backend in {"mysql", "mariadb"}:
                    dsn_dialect = "mysql"
                elif dsn_backend == "sqlite":
                    dsn_dialect = "sqlite"
                else:
                    dsn_dialect = dsn_backend
                if dsn_dialect != self.backend:
                    raise ValueError(
                        f"Database backend {self.backend!r} conflicts with DSN dialect {dsn_dialect!r}."
                    )
        elif self.backend == "sqlite":
            if str(self.sqlite_path) == ":memory:":
                self.dsn = "sqlite:///:memory:"
            else:
                self.dsn = f"sqlite:///{self.sqlite_path.as_posix()}"
        elif self.backend == "postgres":
            url_obj = URL.create(
                drivername="postgresql+pg8000",
                username=self.username or None,
                password=self.password or None,
                host=self.host or "127.0.0.1",
                port=self.port or 5432,
                database=self.database or "soclens",
            )
            self.dsn = url_obj.render_as_string(hide_password=False)
        elif self.backend == "mysql":
            url_obj = URL.create(
                drivername="mysql+pymysql",
                username=self.username or None,
                password=self.password or None,
                host=self.host or "127.0.0.1",
                port=self.port or 3306,
                database=self.database or "soclens",
            )
            self.dsn = url_obj.render_as_string(hide_password=False)

    @staticmethod
    def _normalize_driver_dsn(raw_dsn: str) -> str:
        low = raw_dsn.lower()
        if low.startswith("postgres://"):
            return "postgresql+pg8000://" + raw_dsn[len("postgres://") :]
        if low.startswith("postgresql://"):
            return "postgresql+pg8000://" + raw_dsn[len("postgresql://") :]
        if low.startswith("mysql://"):
            return "mysql+pymysql://" + raw_dsn[len("mysql://") :]
        if low.startswith("mariadb://"):
            return "mysql+pymysql://" + raw_dsn[len("mariadb://") :]
        return raw_dsn

    def effective_dialect(self) -> str:
        """Return normalized logical dialect: ``sqlite``, ``postgres``, or ``mysql``."""
        low = (self.dsn or "").strip().lower()
        if low.startswith(("postgresql", "postgres")):
            return "postgres"
        if low.startswith(("mysql", "mariadb")):
            return "mysql"
        if low.startswith("sqlite"):
            return "sqlite"
        if self.backend in {"sqlite", "postgres", "mysql"}:
            return self.backend
        return "sqlite"

    def __repr__(self) -> str:
        return (
            "DatabaseConfig("
            f"backend={self.backend!r}, "
            f"sqlite_path={self.sqlite_path!r}, "
            f"dsn={_mask_dsn(self.dsn)!r}, "
            f"ssl_mode={self.ssl_mode!r}, "
            f"pool_size={self.pool_size}, "
            f"max_overflow={self.max_overflow}, "
            f"retention_days={self.retention_days}, "
            f"workstation_id={self.workstation_id!r}, "
            f"profile_name={self.profile_name!r}, "
            f"analyst_id={self.analyst_id!r})"
        )


def _validate_pem_path(path_str: str | None, label: str) -> str | None:
    if not path_str:
        return None
    p = Path(path_str).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"{label} file not found: {p}")
    return str(p)


def _build_ssl_context(cfg: DatabaseConfig) -> ssl.SSLContext | None:
    ca_file = _validate_pem_path(cfg.ssl_ca, "TLS CA")
    cert_file = _validate_pem_path(cfg.ssl_cert, "TLS client certificate")
    key_file = _validate_pem_path(cfg.ssl_key, "TLS client key")
    mode = cfg.ssl_mode

    if not ca_file and not cert_file and mode not in {"require", "verify-ca", "verify-full"}:
        return None

    if ca_file:
        ctx = ssl.create_default_context(cafile=ca_file)
    else:
        ctx = ssl.create_default_context()

    if mode == "verify-full":
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
    elif mode == "verify-ca":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED
    elif mode == "require":
        if ca_file:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    elif ca_file:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_REQUIRED

    if cert_file:
        ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)

    return ctx


def _attach_idle_pre_ping(engine: Engine, *, idle_seconds: float = 15.0) -> None:
    """Ping pooled DB connections only after idle gaps to avoid extra WAN RTTs per query."""

    @event.listens_for(engine, "connect")
    def _mark_connected(_dbapi_conn: Any, conn_record: Any) -> None:
        conn_record.info["_soclens_last_ok_at"] = time.monotonic()

    @event.listens_for(engine, "checkin")
    def _mark_checked_in(_dbapi_conn: Any, conn_record: Any) -> None:
        conn_record.info["_soclens_last_ok_at"] = time.monotonic()

    @event.listens_for(engine, "checkout")
    def _ping_if_idle(dbapi_conn: Any, conn_record: Any, _conn_proxy: Any) -> None:
        now_mono = time.monotonic()
        last_ok = float(conn_record.info.get("_soclens_last_ok_at") or 0.0)
        if last_ok > 0.0 and (now_mono - last_ok) < idle_seconds:
            return
        try:
            ok = engine.dialect.do_ping(dbapi_conn)
        except Exception as exc:
            raise DisconnectionError() from exc
        if not ok:
            raise DisconnectionError()
        conn_record.info["_soclens_last_ok_at"] = now_mono


def _build_engine_for_config(cfg: DatabaseConfig) -> tuple[Engine, str]:
    raw_dsn = cfg.dsn or ""
    if not raw_dsn:
        raise ValueError("Database DSN is empty.")
    try:
        url_obj = make_url(raw_dsn)
    except Exception as exc:
        raise ValueError(f"Invalid database DSN: {_sanitize_db_error(exc, cfg)}") from exc

    dialect = cfg.effective_dialect()
    if dialect == "sqlite":
        db_name = url_obj.database or ""
        is_memory = db_name in {"", ":memory:"} or "mode=memory" in raw_dsn.lower()
        if not is_memory and db_name:
            Path(db_name).expanduser().parent.mkdir(parents=True, exist_ok=True)
        connect_args: dict[str, Any] = {"timeout": 10.0, "check_same_thread": False}
        if is_memory:
            engine = create_engine(url_obj, connect_args=connect_args, future=True)
        else:
            engine = create_engine(
                url_obj,
                connect_args=connect_args,
                pool_size=cfg.pool_size,
                max_overflow=cfg.max_overflow,
                pool_timeout=cfg.pool_timeout,
                pool_recycle=cfg.pool_recycle,
                pool_pre_ping=True,
                future=True,
            )

        @event.listens_for(engine, "connect")
        def _configure_sqlite_pragmas(dbapi_conn: Any, _conn_record: Any) -> None:
            cursor = dbapi_conn.cursor()
            try:
                cursor.execute("PRAGMA busy_timeout=5000")
                for attempt in range(6):
                    try:
                        cursor.execute("PRAGMA journal_mode=WAL")
                        break
                    except Exception as exc:
                        msg = str(exc).lower()
                        if ("locked" in msg or "busy" in msg) and attempt < 5:
                            time.sleep(0.015 * (attempt + 1))
                            continue
                        raise
                cursor.execute("PRAGMA synchronous=NORMAL")
                cursor.execute("PRAGMA foreign_keys=ON")
            finally:
                cursor.close()

        return engine, "sqlite"

    if dialect == "postgres":
        ssl_ctx = _build_ssl_context(cfg)
        pg_connect_args: dict[str, Any] = {}
        driver_low = (url_obj.drivername or "").lower()
        connect_timeout = min(15.0, float(cfg.pool_timeout))
        if "pg8000" in driver_low:
            pg_connect_args["timeout"] = connect_timeout
        elif "psycopg" in driver_low:
            pg_connect_args["connect_timeout"] = max(1, int(connect_timeout))
        if ssl_ctx is not None:
            pg_connect_args["ssl_context"] = ssl_ctx
        engine = create_engine(
            url_obj,
            connect_args=pg_connect_args,
            pool_size=cfg.pool_size,
            max_overflow=cfg.max_overflow,
            pool_timeout=cfg.pool_timeout,
            pool_recycle=cfg.pool_recycle,
            pool_pre_ping=False,
            future=True,
        )
        _attach_idle_pre_ping(engine)
        return engine, "postgres"

    if dialect == "mysql":
        ssl_ctx = _build_ssl_context(cfg)
        mysql_connect_args: dict[str, Any] = {}
        driver_low = (url_obj.drivername or "").lower()
        if "pymysql" in driver_low:
            mysql_connect_args["connect_timeout"] = max(1, int(min(15.0, float(cfg.pool_timeout))))
        ssl_dict: dict[str, Any] = {}
        if cfg.ssl_ca:
            ssl_dict["ca"] = str(Path(cfg.ssl_ca).expanduser())
        if cfg.ssl_cert:
            ssl_dict["cert"] = str(Path(cfg.ssl_cert).expanduser())
        if cfg.ssl_key:
            ssl_dict["key"] = str(Path(cfg.ssl_key).expanduser())
        if cfg.ssl_mode in {"verify-ca", "verify-full"}:
            ssl_dict["check_hostname"] = cfg.ssl_mode == "verify-full"
        if ssl_dict:
            mysql_connect_args["ssl"] = ssl_dict
        elif ssl_ctx is not None:
            mysql_connect_args["ssl"] = {"check_hostname": False}
        engine = create_engine(
            url_obj,
            connect_args=mysql_connect_args,
            pool_size=cfg.pool_size,
            max_overflow=cfg.max_overflow,
            pool_timeout=cfg.pool_timeout,
            pool_recycle=cfg.pool_recycle,
            pool_pre_ping=False,
            future=True,
        )
        _attach_idle_pre_ping(engine)
        return engine, "mysql"

    engine = create_engine(
        url_obj,
        pool_size=cfg.pool_size,
        max_overflow=cfg.max_overflow,
        pool_timeout=cfg.pool_timeout,
        pool_recycle=cfg.pool_recycle,
        pool_pre_ping=False,
        future=True,
    )
    _attach_idle_pre_ping(engine)
    return engine, dialect


def test_db_connection(cfg: DatabaseConfig) -> dict[str, Any]:
    """Validate database configuration and execute a live connection/version probe."""
    dialect = cfg.effective_dialect() if isinstance(cfg, DatabaseConfig) else "unknown"
    engine: Engine | None = None
    try:
        engine, dialect = _build_engine_for_config(cfg)
        with engine.connect() as conn:
            if dialect == "sqlite":
                ver = str(conn.execute(text("SELECT sqlite_version()")).scalar_one() or "")
            elif dialect == "postgres":
                ver = str(conn.execute(text("SELECT version()")).scalar_one() or "")
            elif dialect == "mysql":
                ver = str(conn.execute(text("SELECT @@version")).scalar_one() or "")
            else:
                conn.execute(text("SELECT 1"))
                ver = "connected"
        return {
            "ok": True,
            "dialect": dialect,
            "version": ver,
            "error": None,
        }
    except Exception as exc:
        return {
            "ok": False,
            "dialect": dialect,
            "version": "",
            "error": _sanitize_db_error(exc, cfg),
        }
    finally:
        if engine is not None:
            try:
                engine.dispose()
            except Exception:
                pass


setattr(test_db_connection, "__test__", False)


class _TestConnectionDescriptor:
    """Allow ``Any.test_connection(cfg)`` as static AND ``stor.test_connection([cfg])``."""

    def __get__(
        self,
        instance: Any | None,
        owner: type[Any] | None = None,
    ) -> Callable[..., dict[str, Any]]:
        if instance is None:
            return test_db_connection

        def _bound(cfg: DatabaseConfig | None = None) -> dict[str, Any]:
            return test_db_connection(instance.config if cfg is None else cfg)

        return _bound


# ---------------------------------------------------------------------------
# Any & SOCLearningStore
# ---------------------------------------------------------------------------


_SQLITE_LOCKS_GUARD = threading.Lock()
_SQLITE_FILE_LOCKS: dict[str, threading.RLock] = {}


def _get_sqlite_file_lock(dsn: str | None) -> threading.RLock | None:
    """Return a process-wide reentrant lock for file-backed SQLite databases."""
    if not dsn:
        return None
    low = dsn.lower()
    if ":memory:" in low or "mode=memory" in low:
        return None
    try:
        url_obj = make_url(dsn)
        if url_obj.get_backend_name().lower() != "sqlite":
            return None
        db_name = (url_obj.database or "").strip()
        if not db_name or db_name == ":memory:":
            return None
        key = str(Path(db_name).expanduser().resolve())
    except Exception:
        return None
    with _SQLITE_LOCKS_GUARD:
        lock = _SQLITE_FILE_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _SQLITE_FILE_LOCKS[key] = lock
        return lock


def _is_retryable_sqlite_exc(exc: BaseException) -> bool:
    if not isinstance(exc, (OperationalError, IntegrityError)):
        return False
    msg = str(exc).lower()
    if isinstance(exc, OperationalError):
        return any(
            tok in msg
            for tok in (
                "database is locked",
                "database table is locked",
                "table is locked",
                "locked",
                "busy",
                "already exists",
            )
        )
    return "unique constraint failed" in msg or "constraint failed" in msg


def _dialect_insert(dialect: str, table: Table) -> Any | None:
    """Return dialect-specific INSERT supporting ``on_conflict_do_*`` when available."""
    if dialect == "postgres":
        return pg_dialect.insert(table)
    if dialect == "sqlite":
        return sqlite_dialect.insert(table)
    return None


def _upsert_chunk_size(col_count: int) -> int:
    """Choose a multi-row VALUES batch size safely under SQLite/Postgres bind limits."""
    return max(1, min(150, 900 // max(1, int(col_count))))



class StorageEngineBase:
    """Unified multi-dialect persistence manager for SOCLens."""

    test_connection = _TestConnectionDescriptor()

    def __init__(self, config: DatabaseConfig | None = None) -> None:
        self._config = config if config is not None else DatabaseConfig()
        self._lock = threading.RLock()
        self._write_lock = threading.RLock()
        self._wal_ckpt_lock = threading.Lock()
        self._last_wal_ckpt_at: float = 0.0
        self._wal_ckpt_interval_seconds: float = 10.0
        self._engine: Engine | None = None
        self._dialect: str = self._config.effective_dialect()
        self._session_factory: sessionmaker[Session] | None = None
        self._schema_initialized: bool = False
        self._last_live_state_purge_at: float = 0.0
        self._sync_listener: PostgresSyncListener | None = None
        self._write_seq: int = 0
        self._watermark_cache: dict[tuple[str, str], tuple[tuple[int, int], dict[str, Any]]] = {}

    @property
    def config(self) -> DatabaseConfig:
        return self._config

    @property
    def dialect(self) -> str:
        return self._dialect

    def get_sync_listener(self) -> PostgresSyncListener:
        """Return or initialize the PostgreSQL ``LISTEN`` push-sync helper."""
        with self._lock:
            if self._sync_listener is None:
                self._sync_listener = PostgresSyncListener(
                    self.get_engine,
                    dialect=self._dialect,
                )
            return self._sync_listener

    def get_applied_migrations(self) -> _PyList[dict[str, Any]]:
        """Return ordered list of applied schema migrations."""
        self._ensure_ready()
        with self.get_engine().connect() as conn:
            return list_applied_migrations(conn, schema_migrations_table)

    def get_engine(self) -> Engine:
        """Lazily build and return the underlying SQLAlchemy ``Engine``."""
        with self._lock:
            if self._engine is None:
                engine, dialect = _build_engine_for_config(self._config)
                self._engine = engine
                self._dialect = dialect
                self._session_factory = sessionmaker(
                    bind=engine,
                    expire_on_commit=False,
                    future=True,
                )
            return self._engine

    def checkpoint_wal(self, *, force: bool = False) -> bool:
        """Run a non-blocking passive SQLite WAL checkpoint, throttled unless ``force=True``."""
        with self._lock:
            engine = self._engine
            is_sqlite = self._dialect == "sqlite"
        if engine is None or not is_sqlite:
            return False
        now_mono = time.monotonic()
        with self._wal_ckpt_lock:
            if not force and (now_mono - self._last_wal_ckpt_at) < self._wal_ckpt_interval_seconds:
                return False
            self._last_wal_ckpt_at = now_mono
        try:
            with engine.connect() as ckpt_conn:
                ckpt_conn.exec_driver_sql("PRAGMA wal_checkpoint(PASSIVE)")
            return True
        except SQLAlchemyError:
            return False

    def dispose(self) -> None:
        """Dispose the SQLAlchemy connection pool safely."""
        self.checkpoint_wal(force=True)
        with self._lock:
            if self._sync_listener is not None:
                with contextlib.suppress(Exception):
                    self._sync_listener.close()
                self._sync_listener = None
            if self._engine is not None:
                try:
                    self._engine.dispose()
                finally:
                    self._engine = None
                    self._session_factory = None
                    self._schema_initialized = False

    def rebind_config(self, config: DatabaseConfig) -> None:
        """Rebind storage configuration in-place, disposing old engine if DSN changed."""
        with self._lock:
            dsn_changed = (
                config.dsn != self._config.dsn
                or config.backend != self._config.backend
                or config.ssl_mode != self._config.ssl_mode
                or config.ssl_ca != self._config.ssl_ca
            )
            self._config = config
            self._dialect = config.effective_dialect()
            if dsn_changed and self._engine is not None:
                self.dispose()

    def _effective_profile(self, profile_name: str | None = None) -> str:
        """Return sanitized active settings profile name (defaults to ``'default'``)."""
        raw = (
            profile_name
            if (profile_name is not None and str(profile_name).strip())
            else getattr(self._config, "profile_name", "default")
        )
        clean = str(raw or "").strip()[:128]
        return clean or "default"

    def _sqlite_path_lock(self) -> contextlib.AbstractContextManager[Any]:
        if self._dialect != "sqlite":
            return contextlib.nullcontext()
        lock = _get_sqlite_file_lock(self._config.dsn)
        return lock if lock is not None else contextlib.nullcontext()

    @contextmanager
    def session(self, *, immediate: bool = False) -> Iterator[Session]:
        """Yield a transactional SQLAlchemy ``Session`` (commits on exit, rolls back on error)."""
        engine = self.get_engine()
        with self._lock:
            factory = self._session_factory
        assert factory is not None
        is_sqlite = engine.dialect.name == "sqlite"
        path_ctx = self._sqlite_path_lock() if (immediate and is_sqlite) else contextlib.nullcontext()
        with path_ctx:
            sess = factory()
            committed = False
            try:
                if immediate and is_sqlite:
                    sess.connection().exec_driver_sql("BEGIN IMMEDIATE")
                yield sess
                sess.commit()
                committed = True
            except Exception:
                sess.rollback()
                raise
            finally:
                sess.close()
            if committed and is_sqlite and immediate:
                self.checkpoint_wal(force=False)

    def _get_sqlite_change_token(self) -> tuple[Any, ...] | None:
        """Return ``(in_proc_write_seq, db_stat, wal_stat)`` for zero-idle SQLite polling."""
        if self._dialect != "sqlite":
            return None
        sqlite_p = getattr(self._config, "sqlite_path", None)
        dsn = str(getattr(self._config, "dsn", "") or "")
        if not sqlite_p and not dsn or ":memory:" in dsn:
            return (self._write_seq, 0, 0, 0, 0)
        try:
            if sqlite_p is not None:
                db_path = Path(sqlite_p)
            else:
                raw = dsn.removeprefix("sqlite:///") if dsn.startswith("sqlite:///") else dsn
                db_path = Path(raw)
            st_db = db_path.stat()
            wal_path = Path(f"{db_path}-wal")
            if wal_path.exists():
                st_wal = wal_path.stat()
                return (self._write_seq, st_db.st_mtime_ns, st_db.st_size, st_wal.st_mtime_ns, st_wal.st_size)
            return (self._write_seq, st_db.st_mtime_ns, st_db.st_size, 0, 0)
        except OSError:
            return None

    def _run_read_op(self, fn: Callable[[Session], _T]) -> _T:
        """Execute a read-only session with short SQLite busy retry resilience."""
        self.get_engine()
        if self._dialect != "sqlite":
            with self.session(immediate=False) as sess:
                return fn(sess)
        max_attempts = 4
        for attempt in range(max_attempts):
            try:
                with self.session(immediate=False) as sess:
                    return fn(sess)
            except OperationalError as exc:
                if _is_retryable_sqlite_exc(exc) and attempt < max_attempts - 1:
                    time.sleep(0.01 * (attempt + 1) + random.uniform(0.0, 0.015))
                    continue
                raise
        raise RuntimeError("Unreachable read transaction loop exit")

    def _run_write_tx(
        self,
        fn: Callable[[Session], _T],
        *,
        notify_topic: str = "write_tx",
    ) -> _T:
        """Execute a write transaction (serialized with ``BEGIN IMMEDIATE`` + retry on SQLite)."""
        self.get_engine()
        is_sqlite = self._dialect == "sqlite"
        if not is_sqlite:
            with self.session(immediate=False) as sess:
                result = fn(sess)
                if notify_topic and self._dialect == "postgres":
                    emit_postgres_sync_notify(
                        sess,
                        self._dialect,
                        notify_topic,
                        profile_name=self._config.profile_name,
                        instance_id=self._config.workstation_id,
                    )
            if notify_topic and self._sync_listener is not None:
                self._sync_listener.notify_local()
            return result
        max_attempts = 6
        with self._sqlite_path_lock():
            with self._write_lock:
                for attempt in range(max_attempts):
                    try:
                        with self.session(immediate=True) as sess:
                            result = fn(sess)
                        self._write_seq += 1
                        if notify_topic and self._sync_listener is not None:
                            self._sync_listener.notify_local()
                        return result
                    except (OperationalError, IntegrityError) as exc:
                        if _is_retryable_sqlite_exc(exc) and attempt < max_attempts - 1:
                            time.sleep(0.01 * (attempt + 1) + random.uniform(0.0, 0.015))
                            continue
                        raise
        raise RuntimeError("Unreachable write transaction loop exit")

    def _ensure_multiuser_columns(self, conn: Any) -> None:
        """Idempotently add backward-compatible columns to pre-existing databases."""
        insp = inspect(conn)
        migrations: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
            (
                "audit_logs",
                (
                    ("profile_name", "VARCHAR(128) NOT NULL DEFAULT 'default'"),
                    ("ocsf_json", "TEXT NOT NULL DEFAULT '{}'"),
                ),
            ),
            (
                "alert_snapshots",
                (("profile_name", "VARCHAR(128) NOT NULL DEFAULT 'default'"),),
            ),
            (
                "event_ai_panels",
                (
                    ("profile_name", "VARCHAR(128) NOT NULL DEFAULT 'default'"),
                    ("chat_id", "VARCHAR(128) NOT NULL DEFAULT ''"),
                    ("chat_title", "VARCHAR(256) NOT NULL DEFAULT ''"),
                    ("analyst_id", "VARCHAR(128) NOT NULL DEFAULT ''"),
                    ("thinking_json", "TEXT NOT NULL DEFAULT '[]'"),
                ),
            ),
            (
                "queue_item_chats",
                (("profile_name", "VARCHAR(128) NOT NULL DEFAULT 'default'"),),
            ),
            (
                "chat_live_states",
                (("profile_name", "VARCHAR(128) NOT NULL DEFAULT 'default'"),),
            ),
            (
                "freeform_threads",
                (
                    ("owner_id", "VARCHAR(128) NOT NULL DEFAULT ''"),
                    ("owner_workstation", "VARCHAR(128) NOT NULL DEFAULT ''"),
                    ("is_shared", "BOOLEAN NOT NULL DEFAULT FALSE"),
                    ("shared_at", "VARCHAR(64) NOT NULL DEFAULT ''"),
                    ("shared_with_json", "TEXT NOT NULL DEFAULT '[]'"),
                ),
            ),
            (
                "user_credentials",
                (("profile_name", "VARCHAR(128) NOT NULL DEFAULT 'default'"),),
            ),
            (
                "user_profiles",
                (("rf_user", "VARCHAR(255) NOT NULL DEFAULT ''"),),
            ),
            (
                "freeform_messages",
                (("author_id", "VARCHAR(128) NOT NULL DEFAULT ''"),),
            ),
            (
                "soc_learnings",
                (
                    ("tenant_id", "VARCHAR(256) NOT NULL DEFAULT ''"),
                    ("tenant_field", "VARCHAR(128) NOT NULL DEFAULT ''"),
                    ("tenant_scope", "VARCHAR(32) NOT NULL DEFAULT 'unmapped'"),
                ),
            ),
        )
        for tbl_name, col_defs in migrations:
            try:
                cols = {str(c.get("name") or "") for c in insp.get_columns(tbl_name)}
            except SQLAlchemyError:
                continue
            for col_name, col_ddl in col_defs:
                if col_name not in cols:
                    conn.execute(text(f"ALTER TABLE {tbl_name} ADD COLUMN {col_name} {col_ddl}"))
        if self._dialect == "sqlite" and self._config.analyst_id:
            with contextlib.suppress(SQLAlchemyError):
                conn.execute(
                    text("UPDATE freeform_threads SET owner_id = :aid WHERE owner_id = ''"),
                    {"aid": str(self._config.analyst_id)[:128]},
                )
        ensure_composite_pks_and_indexes(conn, self._dialect)

    def ensure_schema(self) -> None:
        """Idempotently create core tables, dialect FTS/GIN indexes, and versioned migrations."""
        with self._sqlite_path_lock():
            with self._lock:
                engine = self.get_engine()
                if self._dialect == "sqlite":
                    max_attempts = 6
                    for attempt in range(max_attempts):
                        try:
                            with engine.connect() as conn:
                                conn.exec_driver_sql("BEGIN IMMEDIATE")
                                try:
                                    METADATA.create_all(conn)
                                    self._ensure_multiuser_columns(conn)
                                    run_schema_migrations(
                                        conn,
                                        self._dialect,
                                        schema_migrations_table,
                                    )
                                    conn.commit()
                                except Exception:
                                    conn.rollback()
                                    raise
                            break
                        except (OperationalError, IntegrityError) as exc:
                            if _is_retryable_sqlite_exc(exc) and attempt < max_attempts - 1:
                                time.sleep(0.01 * (attempt + 1) + random.uniform(0.0, 0.015))
                                continue
                            raise
                else:
                    METADATA.create_all(engine)
                    with engine.begin() as conn:
                        self._ensure_multiuser_columns(conn)
                        run_schema_migrations(
                            conn,
                            self._dialect,
                            schema_migrations_table,
                        )
                        if self._dialect == "mysql":
                            for ddl in (
                                "CREATE FULLTEXT INDEX idx_alerts_history_ft ON alerts_history (title, search_text)",
                                "CREATE FULLTEXT INDEX idx_soc_learnings_ft ON soc_learnings (title, content)",
                            ):
                                try:
                                    conn.execute(text(ddl))
                                except SQLAlchemyError:
                                    pass
                self._schema_initialized = True

    def _ensure_ready(self) -> None:
        if not self._schema_initialized:
            self.ensure_schema()

    @staticmethod
    def _row_to_rf_user_mapping(row: Mapping[Any, Any]) -> dict[str, Any]:
        return {
            "id": int(row.get("id") or 0),
            "analyst_id": str(row.get("analyst_id") or ""),
            "instance_id": str(row.get("instance_id") or "primary"),
            "rf_user_id": str(row.get("rf_user_id") or ""),
            "rf_username": str(row.get("rf_username") or ""),
            "rf_email": str(row.get("rf_email") or ""),
            "rf_display_name": str(row.get("rf_display_name") or ""),
            "source": str(row.get("source") or "auto"),
            "confidence": float(row.get("confidence") or 0.0),
            "locked": bool(row.get("locked", False)),
            "created_at": float(row.get("created_at") or 0.0),
            "updated_at": float(row.get("updated_at") or 0.0),
        }

