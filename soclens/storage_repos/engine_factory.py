"""SQLAlchemy engine factory, TLS context helpers, and connection probe for StorageEngineBase."""

from __future__ import annotations

import contextlib
import ssl
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import DisconnectionError
from sqlalchemy.pool import QueuePool

if TYPE_CHECKING:
    from soclens.storage_repos.engine_base import DatabaseConfig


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

    from soclens.core_config.config import get_tls_min_version

    ctx.minimum_version = get_tls_min_version()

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


def _build_engine_for_config(
    cfg: DatabaseConfig,
    sanitize_err_fn: Any,
) -> tuple[Engine, str]:
    raw_dsn = cfg.dsn or ""
    if not raw_dsn:
        raise ValueError("Database DSN is empty.")
    try:
        url_obj = make_url(raw_dsn)
    except Exception as exc:
        raise ValueError(f"Invalid database DSN: {sanitize_err_fn(exc, cfg)}") from exc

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
        _build_ssl_context(cfg)
        ca_file = _validate_pem_path(cfg.ssl_ca, "TLS CA")
        cert_file = _validate_pem_path(cfg.ssl_cert, "TLS client certificate")
        key_file = _validate_pem_path(cfg.ssl_key, "TLS client key")
        pg_connect_args: dict[str, Any] = {}
        connect_timeout = min(15.0, float(cfg.pool_timeout))
        pg_connect_args["connect_timeout"] = max(1, int(connect_timeout))
        if cfg.ssl_mode:
            pg_connect_args["sslmode"] = cfg.ssl_mode
        if ca_file:
            pg_connect_args["sslrootcert"] = ca_file
        if cert_file:
            pg_connect_args["sslcert"] = cert_file
        if key_file:
            pg_connect_args["sslkey"] = key_file
        engine = create_engine(
            url_obj,
            connect_args=pg_connect_args,
            poolclass=QueuePool,
            pool_size=cfg.pool_size,
            max_overflow=cfg.max_overflow,
            pool_timeout=cfg.pool_timeout,
            pool_recycle=cfg.pool_recycle,
            pool_pre_ping=True,
            future=True,
        )

        @event.listens_for(engine, "connect")
        def _register_pgvector_on_connect(dbapi_conn: Any, _conn_record: Any) -> None:
            with contextlib.suppress(Exception):
                from pgvector.psycopg import register_vector  # type: ignore[import-untyped]

                register_vector(dbapi_conn)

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


def test_db_connection(cfg: DatabaseConfig, sanitize_err_fn: Any) -> dict[str, Any]:
    """Validate database configuration and execute a live connection/version probe."""
    dialect = cfg.effective_dialect() if hasattr(cfg, "effective_dialect") else "unknown"
    engine: Engine | None = None
    try:
        engine, dialect = _build_engine_for_config(cfg, sanitize_err_fn)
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
            "error": sanitize_err_fn(exc, cfg),
        }
    finally:
        if engine is not None:
            try:
                engine.dispose()
            except Exception:
                pass


__all__ = [
    "_attach_idle_pre_ping",
    "_build_engine_for_config",
    "_build_ssl_context",
    "_validate_pem_path",
    "test_db_connection",
]
