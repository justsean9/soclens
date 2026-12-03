"""Programmatic Alembic runner with automatic legacy v1-v3 stamp bridging."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text
from sqlalchemy.engine import Connection, Engine

BASELINE_REVISION = "0003_v3_2_baseline"
HEAD_REVISION = "0004_v3_3_head"
_ALEMBIC_ENV_DIR = Path(__file__).resolve().parent


def build_alembic_config(
    dsn: str = "",
    *,
    connection: Connection | None = None,
) -> Config:
    """Construct an in-memory ``alembic.config.Config`` pointing to ``alembic_env``."""
    cfg = Config()
    cfg.set_main_option("script_location", str(_ALEMBIC_ENV_DIR))
    if dsn:
        # ConfigParser treats '%' as interpolation unless escaped.
        cfg.set_main_option("sqlalchemy.url", dsn.replace("%", "%%"))
    if connection is not None:
        cfg.attributes["connection"] = connection
    return cfg


def _has_legacy_schema(conn: Connection) -> bool:
    insp = inspect(conn)
    if insp.has_table("schema_migrations"):
        row = conn.execute(text("SELECT 1 FROM schema_migrations LIMIT 1")).first()
        if row is not None:
            return True
    if insp.has_table("schema_meta"):
        row = conn.execute(text("SELECT 1 FROM schema_meta LIMIT 1")).first()
        if row is not None:
            return True
    # Pre-Alembic databases with core tables but no alembic_version
    return insp.has_table("alert_snapshots") or insp.has_table("soc_learnings")


def run_alembic_upgrade(
    conn: Connection,
    *,
    dsn: str = "",
    target: str = "head",
) -> dict[str, Any]:
    """Bridge legacy v1-v3 DBs to ``0003_v3_2_baseline`` and upgrade to ``head``."""
    cfg = build_alembic_config(dsn, connection=conn)
    insp = inspect(conn)
    has_alembic_tbl = insp.has_table("alembic_version")
    current_rev: str | None = None
    if has_alembic_tbl:
        ctx = MigrationContext.configure(conn)
        current_rev = ctx.get_current_revision()

    stamped_baseline = False
    if current_rev is None and _has_legacy_schema(conn):
        command.stamp(cfg, BASELINE_REVISION)
        stamped_baseline = True

    command.upgrade(cfg, target)
    ctx_after = MigrationContext.configure(conn)
    return {
        "stamped_baseline": stamped_baseline,
        "previous_revision": current_rev,
        "current_revision": ctx_after.get_current_revision(),
        "head_revision": HEAD_REVISION,
    }


def get_alembic_current(engine_or_conn: Engine | Connection) -> dict[str, Any]:
    """Return current Alembic revision and head status for an active DB."""
    cfg = build_alembic_config()
    script = ScriptDirectory.from_config(cfg)
    heads = script.get_heads()
    head_rev = heads[0] if heads else HEAD_REVISION

    def _read(conn: Connection) -> str | None:
        insp = inspect(conn)
        if not insp.has_table("alembic_version"):
            return None
        return MigrationContext.configure(conn).get_current_revision()

    if isinstance(engine_or_conn, Connection):
        curr = _read(engine_or_conn)
    else:
        with engine_or_conn.connect() as conn:
            curr = _read(conn)

    return {
        "current_revision": curr,
        "head_revision": head_rev,
        "up_to_date": curr == head_rev,
    }


def get_alembic_history(engine_or_conn: Engine | Connection | None = None) -> list[dict[str, Any]]:
    """Return ordered Alembic revision history from oldest to head."""
    cfg = build_alembic_config()
    script = ScriptDirectory.from_config(cfg)
    current_rev = (
        get_alembic_current(engine_or_conn).get("current_revision")
        if engine_or_conn is not None
        else None
    )
    entries: list[dict[str, Any]] = []
    for rev in reversed(list(script.walk_revisions())):
        entries.append(
            {
                "revision": rev.revision,
                "down_revision": rev.down_revision,
                "doc": (rev.doc or "").strip(),
                "is_current": rev.revision == current_rev,
                "is_head": rev.revision == HEAD_REVISION,
            }
        )
    return entries


__all__ = [
    "BASELINE_REVISION",
    "HEAD_REVISION",
    "build_alembic_config",
    "get_alembic_current",
    "get_alembic_history",
    "run_alembic_upgrade",
]
