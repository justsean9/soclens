"""Versioned schema migrations, PostgreSQL GIN full-text indexes, and LISTEN/NOTIFY sync.

Provides an ordered, idempotent migration runner across SQLite, PostgreSQL, and
MySQL without requiring external Alembic runtime configuration files, plus
PostgreSQL ``pg_notify`` / ``LISTEN`` push-sync helpers with clean polling fallback.
"""

from __future__ import annotations

import contextlib
import json
import logging
import select
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import Table, insert, inspect, text
from sqlalchemy import select as sa_select
from sqlalchemy.exc import SQLAlchemyError

logger = logging.getLogger("soclens.storage_repos.migrations")

SCHEMA_VERSION: int = 3
POSTGRES_SYNC_CHANNEL: str = "soclens_sync"

POSTGRES_GIN_INDEX_STATEMENTS: tuple[str, ...] = (
    (
        "CREATE INDEX IF NOT EXISTS idx_alerts_history_fts_gin "
        "ON alerts_history USING gin ("
        "to_tsvector('english', coalesce(title, '') || ' ' || coalesce(search_text, ''))"
        ")"
    ),
    (
        "CREATE INDEX IF NOT EXISTS idx_soc_learnings_fts_gin "
        "ON soc_learnings USING gin ("
        "to_tsvector('english', coalesce(title, '') || ' ' || coalesce(content, '') || ' ' || coalesce(tags_text, ''))"
        ")"
    ),
    (
        "CREATE INDEX IF NOT EXISTS idx_soc_entities_fts_gin "
        "ON soc_entities USING gin ("
        "to_tsvector('english', coalesce(canonical_name, '') || ' ' || coalesce(display_name, '') || ' ' || coalesce(aliases_json, ''))"
        ")"
    ),
)

MULTIUSER_INDEX_STATEMENTS: tuple[str, ...] = (
    "CREATE INDEX IF NOT EXISTS ix_audit_logs_prof_created ON audit_logs (profile_name, created_at, entry_id)",
    "CREATE INDEX IF NOT EXISTS ix_event_ai_panels_profile_name ON event_ai_panels (profile_name)",
    "CREATE INDEX IF NOT EXISTS ix_event_ai_panels_profile_created ON event_ai_panels (profile_name, created_at)",
    "CREATE INDEX IF NOT EXISTS ix_chat_live_states_profile_name ON chat_live_states (profile_name)",
    "CREATE INDEX IF NOT EXISTS ix_audit_logs_profile_name ON audit_logs (profile_name)",
    "CREATE INDEX IF NOT EXISTS ix_alert_snapshots_prof_upd ON alert_snapshots (profile_name, updated_at)",
    "CREATE INDEX IF NOT EXISTS ix_ai_runs_profile_scope_updated ON ai_runs (profile_name, scope_type, scope_id, updated_at)",
)


@dataclass(frozen=True)
class SchemaMigration:
    """Single ordered, idempotent database schema migration step."""

    version: int
    name: str
    description: str
    apply_fn: Callable[[Any, str], None]


def _migration_v1_baseline(conn: Any, dialect: str) -> None:
    """Baseline v1 migration ensuring SQLite FTS5 virtual tables exist."""
    if dialect == "sqlite":
        conn.execute(
            text(
                "CREATE VIRTUAL TABLE IF NOT EXISTS alerts_history_fts USING fts5("
                "alert_row_id UNINDEXED, "
                "source UNINDEXED, "
                "alert_id UNINDEXED, "
                "title, "
                "search_text)"
            )
        )
        conn.execute(
            text(
                "CREATE VIRTUAL TABLE IF NOT EXISTS soc_learnings_fts USING fts5("
                "learning_id UNINDEXED, "
                "title, "
                "content, "
                "tags_text)"
            )
        )


def ensure_composite_pks_and_indexes(conn: Any, dialect: str) -> None:
    """Ensure composite primary keys and multi-user/GIN indexes across dialects."""
    _facade = sys.modules.get("soclens.storage_repos.migrations")
    _inspect = getattr(_facade, "inspect", inspect) if _facade is not None else inspect
    insp = _inspect(conn)

    with contextlib.suppress(SQLAlchemyError):
        snap_pk_info = insp.get_pk_constraint("alert_snapshots") or {}
        snap_pk_cols = [str(c) for c in (snap_pk_info.get("constrained_columns") or [])]
        if snap_pk_cols and "profile_name" not in snap_pk_cols:
            if dialect == "sqlite":
                conn.execute(
                    text(
                        "CREATE TABLE IF NOT EXISTS alert_snapshots__v2 ("
                        "profile_name VARCHAR(128) NOT NULL DEFAULT 'default', "
                        "source VARCHAR(64) NOT NULL, "
                        "timeframe VARCHAR(64) NOT NULL DEFAULT 'last_24h', "
                        "fetched_at FLOAT NOT NULL, "
                        "meta_json TEXT NOT NULL DEFAULT '{}', "
                        "items_json TEXT NOT NULL DEFAULT '[]', "
                        "updated_at FLOAT NOT NULL, "
                        "PRIMARY KEY (profile_name, source))"
                    )
                )
                conn.execute(
                    text(
                        "INSERT OR IGNORE INTO alert_snapshots__v2 "
                        "(profile_name, source, timeframe, fetched_at, meta_json, items_json, updated_at) "
                        "SELECT CASE WHEN COALESCE(profile_name, '') = '' THEN 'default' ELSE profile_name END, "
                        "source, timeframe, fetched_at, meta_json, items_json, updated_at "
                        "FROM alert_snapshots"
                    )
                )
                conn.execute(text("DROP TABLE alert_snapshots"))
                conn.execute(text("ALTER TABLE alert_snapshots__v2 RENAME TO alert_snapshots"))
                conn.execute(
                    text(
                        "CREATE INDEX IF NOT EXISTS ix_alert_snapshots_prof_upd "
                        "ON alert_snapshots (profile_name, updated_at)"
                    )
                )
            elif dialect == "postgres":
                pk_name = str(snap_pk_info.get("name") or "alert_snapshots_pkey").replace('"', '""')
                conn.execute(text(f'ALTER TABLE alert_snapshots DROP CONSTRAINT "{pk_name}"'))
                conn.execute(
                    text("ALTER TABLE alert_snapshots ADD PRIMARY KEY (profile_name, source)")
                )
            elif dialect == "mysql":
                conn.execute(
                    text(
                        "ALTER TABLE alert_snapshots DROP PRIMARY KEY, "
                        "ADD PRIMARY KEY (profile_name, source)"
                    )
                )

    with contextlib.suppress(SQLAlchemyError):
        pk_info = insp.get_pk_constraint("queue_item_chats") or {}
        pk_cols = [str(c) for c in (pk_info.get("constrained_columns") or [])]
        if pk_cols and ("event_key" not in pk_cols or "profile_name" not in pk_cols):
            if dialect == "sqlite":
                conn.execute(
                    text(
                        "CREATE TABLE IF NOT EXISTS queue_item_chats__v2 ("
                        "profile_name VARCHAR(128) NOT NULL DEFAULT 'default', "
                        "chat_id VARCHAR(128) NOT NULL, "
                        "event_key VARCHAR(512) NOT NULL, "
                        "title VARCHAR(256) NOT NULL DEFAULT 'Main Triage Chat', "
                        "created_by VARCHAR(128) NOT NULL DEFAULT '', "
                        "created_at VARCHAR(64) NOT NULL DEFAULT '', "
                        "updated_at VARCHAR(64) NOT NULL DEFAULT '', "
                        "PRIMARY KEY (profile_name, chat_id, event_key))"
                    )
                )
                conn.execute(
                    text(
                        "INSERT OR IGNORE INTO queue_item_chats__v2 "
                        "(profile_name, chat_id, event_key, title, created_by, created_at, updated_at) "
                        "SELECT CASE WHEN COALESCE(profile_name, '') = '' THEN 'default' ELSE profile_name END, "
                        "chat_id, event_key, title, created_by, created_at, updated_at "
                        "FROM queue_item_chats"
                    )
                )
                conn.execute(text("DROP TABLE queue_item_chats"))
                conn.execute(text("ALTER TABLE queue_item_chats__v2 RENAME TO queue_item_chats"))
                conn.execute(
                    text(
                        "CREATE INDEX IF NOT EXISTS ix_queue_item_chats_ev_upd "
                        "ON queue_item_chats (profile_name, event_key, updated_at)"
                    )
                )
            elif dialect == "postgres":
                pk_name = str(pk_info.get("name") or "queue_item_chats_pkey").replace('"', '""')
                conn.execute(text(f'ALTER TABLE queue_item_chats DROP CONSTRAINT "{pk_name}"'))
                conn.execute(
                    text("ALTER TABLE queue_item_chats ADD PRIMARY KEY (profile_name, chat_id, event_key)")
                )
            elif dialect == "mysql":
                conn.execute(
                    text(
                        "ALTER TABLE queue_item_chats DROP PRIMARY KEY, "
                        "ADD PRIMARY KEY (profile_name, chat_id, event_key)"
                    )
                )

    if dialect in ("sqlite", "postgres"):
        for idx_sql in MULTIUSER_INDEX_STATEMENTS:
            with contextlib.suppress(SQLAlchemyError):
                conn.execute(text(idx_sql))

    if dialect == "postgres":
        for gin_sql in POSTGRES_GIN_INDEX_STATEMENTS:
            with contextlib.suppress(SQLAlchemyError):
                conn.execute(text(gin_sql))


def _migration_v2_postgres_pk_gin_and_kdf(conn: Any, dialect: str) -> None:
    """v2: Fix PostgreSQL composite PK checks, add PostgreSQL GIN FTS indexes & KDF v2 support."""
    ensure_composite_pks_and_indexes(conn, dialect)


def _add_column_if_missing(
    conn: Any,
    insp: Any,
    table_name: str,
    col_name: str,
    ddl_by_dialect: dict[str, str],
    dialect: str,
) -> None:
    """Idempotently add a column to an existing table if it is not yet present."""
    with contextlib.suppress(SQLAlchemyError):
        if not insp.has_table(table_name):
            return
        cols = {str(c.get("name") or "").lower() for c in insp.get_columns(table_name)}
        if col_name.lower() in cols:
            return
        ddl = ddl_by_dialect.get(dialect) or ddl_by_dialect.get("default")
        if ddl:
            conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {ddl}"))


def _try_enable_sqlite_vec(conn: Any) -> bool:
    """Load sqlite-vec into an active SQLite connection and create vec0 table when supported."""
    try:
        import sqlite_vec  # type: ignore[import-untyped]
    except ImportError:
        return False
    try:
        raw_conn = getattr(conn, "connection", None)
        driver_conn = getattr(raw_conn, "driver_connection", None) or getattr(
            raw_conn, "connection", raw_conn
        )
        if driver_conn is None or not hasattr(driver_conn, "enable_load_extension"):
            return False
        driver_conn.enable_load_extension(True)
        try:
            sqlite_vec.load(driver_conn)
        finally:
            with contextlib.suppress(Exception):
                driver_conn.enable_load_extension(False)
        conn.execute(
            text(
                "CREATE VIRTUAL TABLE IF NOT EXISTS soc_learnings_vec USING vec0("
                "learning_id TEXT PRIMARY KEY, "
                "embedding float[384])"
            )
        )
        return True
    except Exception as exc:
        logger.debug("sqlite-vec virtual table skipped: %s", exc)
        return False


def _migration_v3_personas_entity_graph_and_query_telemetry(conn: Any, dialect: str) -> None:
    """v3: Add persona_id / metadata_json / locked columns, FTS5/GIN entity indexes, and vector tables."""
    _facade = sys.modules.get("soclens.storage_repos.migrations")
    _inspect = getattr(_facade, "inspect", inspect) if _facade is not None else inspect
    insp = _inspect(conn)

    persona_col_ddl = {
        "sqlite": "persona_id VARCHAR(128) NOT NULL DEFAULT ''",
        "postgres": "persona_id VARCHAR(128) NOT NULL DEFAULT ''",
        "mysql": "persona_id VARCHAR(128) NOT NULL DEFAULT ''",
    }
    for tbl in ("freeform_threads", "queue_item_chats", "event_ai_panels", "ai_runs"):
        _add_column_if_missing(conn, insp, tbl, "persona_id", persona_col_ddl, dialect)

    _add_column_if_missing(
        conn,
        insp,
        "soc_learnings",
        "metadata_json",
        {
            "sqlite": "metadata_json TEXT NOT NULL DEFAULT '{}'",
            "postgres": "metadata_json TEXT NOT NULL DEFAULT '{}'",
            "mysql": "metadata_json TEXT NOT NULL",
        },
        dialect,
    )
    _add_column_if_missing(
        conn,
        insp,
        "soc_learnings",
        "locked",
        {
            "sqlite": "locked BOOLEAN NOT NULL DEFAULT 0",
            "postgres": "locked BOOLEAN NOT NULL DEFAULT FALSE",
            "mysql": "locked TINYINT(1) NOT NULL DEFAULT 0",
        },
        dialect,
    )

    if dialect == "sqlite":
        conn.execute(
            text(
                "CREATE VIRTUAL TABLE IF NOT EXISTS soc_entities_fts USING fts5("
                "entity_id UNINDEXED, "
                "entity_type UNINDEXED, "
                "canonical_name, "
                "display_name, "
                "aliases_text, "
                "attributes_text)"
            )
        )
        _try_enable_sqlite_vec(conn)
    elif dialect == "postgres":
        with contextlib.suppress(SQLAlchemyError):
            conn.execute(text(POSTGRES_GIN_INDEX_STATEMENTS[-1]))
        with contextlib.suppress(SQLAlchemyError):
            has_vec = conn.execute(
                text("SELECT 1 FROM pg_extension WHERE extname = 'vector' LIMIT 1")
            ).first()
            if has_vec is not None:
                conn.execute(
                    text("ALTER TABLE soc_learnings ADD COLUMN IF NOT EXISTS embedding vector(384)")
                )

    if dialect in ("sqlite", "postgres"):
        for idx_sql in (
            "CREATE INDEX IF NOT EXISTS ix_soc_entities_type_name ON soc_entities (entity_type, canonical_name)",
            "CREATE INDEX IF NOT EXISTS ix_soc_entity_edges_src_rel ON soc_entity_edges (src_entity_id, rel_type, valid_until)",
            "CREATE INDEX IF NOT EXISTS ix_soc_entity_edges_dst_rel ON soc_entity_edges (dst_entity_id, rel_type, valid_until)",
            "CREATE INDEX IF NOT EXISTS ix_query_telemetry_conn_scope ON query_telemetry (connector, target_scope, created_at)",
        ):
            with contextlib.suppress(SQLAlchemyError):
                conn.execute(text(idx_sql))


MIGRATIONS: tuple[SchemaMigration, ...] = (
    SchemaMigration(
        version=1,
        name="initial_schema_v1",
        description="Initial multi-dialect SOCLens schema and SQLite FTS5 virtual tables.",
        apply_fn=_migration_v1_baseline,
    ),
    SchemaMigration(
        version=2,
        name="postgres_pk_gin_and_kdf_v2",
        description="PostgreSQL composite primary key migration fix, GIN full-text indexes, and KDF v2.",
        apply_fn=_migration_v2_postgres_pk_gin_and_kdf,
    ),
    SchemaMigration(
        version=3,
        name="personas_entity_graph_and_query_telemetry_v3",
        description="v3 schema: soc_personas, soc_entities, soc_entity_edges, query_telemetry, FTS5/GIN, and vector tables.",
        apply_fn=_migration_v3_personas_entity_graph_and_query_telemetry,
    ),
)


def run_schema_migrations(
    conn: Any,
    dialect: str,
    schema_migrations_table: Table,
) -> list[int]:
    """Apply all pending ordered migrations idempotently and record them in ``schema_migrations``."""
    norm_dialect = "postgres" if dialect == "postgresql" else str(dialect or "").strip().lower()
    # Always ensure baseline FTS / composite PK / GIN invariants even on pre-populated DBs
    _migration_v1_baseline(conn, norm_dialect)
    ensure_composite_pks_and_indexes(conn, norm_dialect)
    _migration_v3_personas_entity_graph_and_query_telemetry(conn, norm_dialect)

    existing_rows = conn.execute(sa_select(schema_migrations_table.c.version)).all()
    applied_versions = {int(r[0]) for r in existing_rows if r and r[0] is not None}

    newly_applied: list[int] = []
    for migration in MIGRATIONS:
        if migration.version in applied_versions:
            continue
        migration.apply_fn(conn, norm_dialect)
        conn.execute(
            insert(schema_migrations_table).values(
                version=migration.version,
                name=migration.name,
                applied_at=time.time(),
            )
        )
        applied_versions.add(migration.version)
        newly_applied.append(migration.version)
    return newly_applied


def list_applied_migrations(conn: Any, schema_migrations_table: Table) -> list[dict[str, Any]]:
    """Return ordered list of applied schema migrations."""
    rows = conn.execute(
        sa_select(
            schema_migrations_table.c.version,
            schema_migrations_table.c.name,
            schema_migrations_table.c.applied_at,
        ).order_by(schema_migrations_table.c.version.asc())
    ).all()
    return [
        {
            "version": int(r[0]),
            "name": str(r[1] or ""),
            "applied_at": float(r[2] or 0.0),
        }
        for r in rows
    ]


def emit_postgres_sync_notify(
    conn_or_session: Any,
    dialect: str,
    topic: str,
    *,
    profile_name: str = "default",
    instance_id: str = "",
    extra: dict[str, Any] | None = None,
) -> bool:
    """Emit ``pg_notify('soclens_sync', payload)`` inside a PostgreSQL write session."""
    norm_dialect = "postgres" if dialect == "postgresql" else str(dialect or "").strip().lower()
    if norm_dialect != "postgres":
        return False
    payload_obj: dict[str, Any] = {
        "topic": str(topic or "sync")[:64],
        "profile": str(profile_name or "default")[:128],
        "instance": str(instance_id or "")[:64],
        "ts": round(time.time(), 4),
    }
    if extra:
        for k, v in extra.items():
            if isinstance(v, (str, int, float, bool)) or v is None:
                payload_obj[str(k)[:32]] = v
    raw_payload = json.dumps(payload_obj, separators=(",", ":"))
    if len(raw_payload.encode("utf-8")) > 7500:
        raw_payload = json.dumps(
            {"topic": payload_obj["topic"], "profile": payload_obj["profile"], "ts": payload_obj["ts"]},
            separators=(",", ":"),
        )
    try:
        conn_or_session.execute(
            text("SELECT pg_notify(:chan, :payload)"),
            {"chan": POSTGRES_SYNC_CHANNEL, "payload": raw_payload},
        )
        return True
    except Exception as exc:
        logger.debug("PostgreSQL pg_notify skipped: %s", exc)
        return False


class PostgresSyncListener:
    """Dedicated PostgreSQL ``LISTEN soclens_sync`` push listener with clean polling fallback."""

    def __init__(
        self,
        engine_getter: Callable[[], Any],
        *,
        dialect: str,
        channel: str = POSTGRES_SYNC_CHANNEL,
    ) -> None:
        self._engine_getter = engine_getter
        self._dialect = "postgres" if dialect == "postgresql" else str(dialect or "").strip().lower()
        self._channel = str(channel or POSTGRES_SYNC_CHANNEL)
        self._wake_event = threading.Event()
        self._closed = False
        self._lock = threading.Lock()
        self._raw_conn: Any = None
        self._last_connect_attempt: float = 0.0
        self._received_count: int = 0

    @property
    def enabled(self) -> bool:
        return self._dialect == "postgres" and not self._closed

    @property
    def received_count(self) -> int:
        return self._received_count

    def notify_local(self) -> None:
        """Wake any waiting sync worker immediately."""
        self._wake_event.set()

    def _ensure_listen_connection(self) -> Any:
        if not self.enabled:
            return None
        with self._lock:
            if self._raw_conn is not None:
                return self._raw_conn
            now = time.monotonic()
            if now - self._last_connect_attempt < 5.0:
                return None
            self._last_connect_attempt = now
            try:
                engine = self._engine_getter()
                raw_conn = engine.raw_connection()
                driver_conn = getattr(raw_conn, "driver_connection", None) or getattr(
                    raw_conn, "connection", raw_conn
                )
                if hasattr(driver_conn, "autocommit"):
                    driver_conn.autocommit = True
                cur = driver_conn.cursor()
                try:
                    safe_chan = "".join(ch for ch in self._channel if ch.isalnum() or ch == "_")
                    cur.execute(f"LISTEN {safe_chan}")
                finally:
                    with contextlib.suppress(Exception):
                        cur.close()
                self._raw_conn = raw_conn
                return raw_conn
            except Exception as exc:
                logger.debug("PostgresSyncListener LISTEN setup unavailable, falling back to poll: %s", exc)
                self._raw_conn = None
                return None

    def _drain_notifications(self, raw_conn: Any) -> int:
        driver_conn = getattr(raw_conn, "driver_connection", None) or getattr(
            raw_conn, "connection", raw_conn
        )
        notifs = getattr(driver_conn, "notifications", None)
        drained = 0
        if notifs is not None:
            while True:
                try:
                    if hasattr(notifs, "popleft"):
                        notifs.popleft()
                    elif isinstance(notifs, list) and notifs:
                        notifs.pop(0)
                    else:
                        break
                    drained += 1
                except IndexError:
                    break
        if drained > 0:
            self._received_count += drained
        return drained

    def wait_for_change(self, stop_event: threading.Event, timeout: float) -> bool:
        """Wait up to ``timeout`` seconds; return ``True`` if ``stop_event`` was set, ``False`` otherwise."""
        wait_total = max(0.05, float(timeout))
        if stop_event.is_set():
            return True
        if self._wake_event.is_set():
            self._wake_event.clear()
            return stop_event.is_set()

        if not self.enabled:
            deadline = time.monotonic() + wait_total
            while not stop_event.is_set():
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return False
                if self._wake_event.wait(timeout=min(0.25, rem)):
                    self._wake_event.clear()
                    return stop_event.is_set()
            return True

        raw_conn = self._ensure_listen_connection()
        if raw_conn is None:
            return stop_event.wait(timeout=wait_total)

        driver_conn = getattr(raw_conn, "driver_connection", None) or getattr(
            raw_conn, "connection", raw_conn
        )
        # Native psycopg 3 connection exposes conn.notifies(timeout=...) generator
        notifies_fn = getattr(driver_conn, "notifies", None)
        if callable(notifies_fn):
            deadline = time.monotonic() + wait_total
            try:
                while not stop_event.is_set():
                    if self._wake_event.is_set():
                        self._wake_event.clear()
                        return stop_event.is_set()
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        return False
                    step = min(0.25, rem)
                    got = 0
                    for _notif in notifies_fn(timeout=step, stop_after=1):
                        got += 1
                        break
                    if got > 0:
                        self._received_count += got
                        return stop_event.is_set()
                return True
            except Exception as exc:
                logger.debug("PostgresSyncListener psycopg notifies reset: %s", exc)
                self._reset_connection()
                rem = max(0.0, deadline - time.monotonic())
                return stop_event.wait(timeout=rem) if rem > 0 else stop_event.is_set()

        sock = getattr(driver_conn, "_usock", None)
        deadline = time.monotonic() + wait_total
        try:
            if self._drain_notifications(raw_conn) > 0:
                return stop_event.is_set()
            while not stop_event.is_set():
                if self._wake_event.is_set():
                    self._wake_event.clear()
                    return stop_event.is_set()
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return False
                step = min(0.25, rem)
                if sock is not None:
                    readable, _, _ = select.select([sock], [], [], step)
                    if readable:
                        cur = driver_conn.cursor()
                        try:
                            cur.execute("SELECT 1")
                            cur.fetchall()
                        finally:
                            with contextlib.suppress(Exception):
                                cur.close()
                        if self._drain_notifications(raw_conn) > 0:
                            return stop_event.is_set()
                else:
                    if stop_event.wait(timeout=step):
                        return True
                    cur = driver_conn.cursor()
                    try:
                        cur.execute("SELECT 1")
                        cur.fetchall()
                    finally:
                        with contextlib.suppress(Exception):
                            cur.close()
                    if self._drain_notifications(raw_conn) > 0:
                        return stop_event.is_set()
            return True
        except Exception as exc:
            logger.debug("PostgresSyncListener socket poll reset: %s", exc)
            self._reset_connection()
            rem = max(0.0, deadline - time.monotonic())
            return stop_event.wait(timeout=rem) if rem > 0 else stop_event.is_set()

    def _reset_connection(self) -> None:
        with self._lock:
            conn = self._raw_conn
            self._raw_conn = None
        if conn is not None:
            with contextlib.suppress(Exception):
                conn.close()

    def close(self) -> None:
        self._closed = True
        self._wake_event.set()
        self._reset_connection()


__all__ = [
    "MIGRATIONS",
    "MULTIUSER_INDEX_STATEMENTS",
    "POSTGRES_GIN_INDEX_STATEMENTS",
    "POSTGRES_SYNC_CHANNEL",
    "PostgresSyncListener",
    "SCHEMA_VERSION",
    "SchemaMigration",
    "emit_postgres_sync_notify",
    "ensure_composite_pks_and_indexes",
    "list_applied_migrations",
    "run_schema_migrations",
]
