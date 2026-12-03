"""Tests for Slice D psycopg 3 pooling, LISTEN/NOTIFY, Alembic migrations, and CLI db commands."""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import inspect, text

from soclens.cli import main as cli_main
from soclens.ops.doctor import run_doctor_checks
from soclens.storage_repos import DatabaseConfig, StorageManager
from soclens.storage_repos.alembic_env import BASELINE_REVISION, HEAD_REVISION
from soclens.storage_repos.migrations import PostgresSyncListener


def test_postgres_dsn_normalization_and_pg8000_deprecation_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    import soclens.storage_repos.engine_base as eb

    eb._PG8000_DEPRECATION_WARNED = False
    caplog.set_level(logging.WARNING, logger="soclens.storage_repos")

    cfg_legacy = DatabaseConfig(
        backend="postgres",
        dsn="postgresql+pg8000://soc:pw@192.0.2.10:5432/soclens",
    )
    assert cfg_legacy.dsn == "postgresql+psycopg://soc:pw@192.0.2.10:5432/soclens"
    assert any("postgresql+pg8000://" in rec.getMessage() for rec in caplog.records)

    cfg_std = DatabaseConfig(
        backend="postgres",
        dsn="postgres://soc:pw@192.0.2.10:5432/soclens",
    )
    assert cfg_std.dsn == "postgresql+psycopg://soc:pw@192.0.2.10:5432/soclens"

    cfg_fields = DatabaseConfig(
        backend="postgres",
        host="192.0.2.10",
        database="soclens",
        username="soc",
        password="pw",
    )
    assert cfg_fields.dsn is not None
    assert cfg_fields.dsn.startswith("postgresql+psycopg://")


def test_psycopg_native_notifies_listener() -> None:
    class _FakePsycopgConn:
        autocommit = False

        def cursor(self) -> Any:
            class _Cur:
                def execute(self, _sql: str) -> None:
                    pass

                def close(self) -> None:
                    pass

            return _Cur()

        def notifies(self, *, timeout: float = 0.25, stop_after: int = 1) -> Any:
            del timeout, stop_after
            yield ("soclens_sync", '{"topic":"triage_update"}')

        def close(self) -> None:
            pass

    class _FakeRawConn:
        driver_connection = _FakePsycopgConn()

        def close(self) -> None:
            pass

    class _FakeEngine:
        def raw_connection(self) -> Any:
            return _FakeRawConn()

    listener = PostgresSyncListener(lambda: _FakeEngine(), dialect="postgres")
    try:
        stop_ev = threading.Event()
        stopped = listener.wait_for_change(stop_ev, timeout=0.5)
        assert stopped is False
        assert listener.received_count == 1
    finally:
        listener.close()


def test_alembic_fresh_db_and_legacy_v1_v3_stamp_bridge(tmp_path: Path) -> None:
    # 1. Fresh SQLite DB reaches HEAD_REVISION automatically
    fresh_db = tmp_path / "fresh.db"
    stor = StorageManager(DatabaseConfig(sqlite_path=fresh_db))
    try:
        stor.ensure_schema()
        status = stor.get_alembic_status()
        assert status["current_revision"] == HEAD_REVISION
        assert status["head_revision"] == HEAD_REVISION
        assert status["up_to_date"] is True
        hist = stor.get_alembic_history()
        revs = [h["revision"] for h in hist]
        assert BASELINE_REVISION in revs
        assert HEAD_REVISION in revs
    finally:
        stor.dispose()

    # 2. Pre-Alembic legacy v1-v3 SQLite DB bridges seamlessly via stamp -> upgrade head
    legacy_db = tmp_path / "legacy.db"
    raw_conn = sqlite3.connect(legacy_db)
    try:
        raw_conn.execute("CREATE TABLE schema_meta (schema_version INTEGER)")
        raw_conn.execute("INSERT INTO schema_meta VALUES (3)")
        raw_conn.execute(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT, applied_at REAL)"
        )
        raw_conn.execute("INSERT INTO schema_migrations VALUES (1, 'initial_schema_v1', 1.0)")
        raw_conn.commit()
    finally:
        raw_conn.close()

    legacy_stor = StorageManager(DatabaseConfig(sqlite_path=legacy_db))
    try:
        legacy_stor.ensure_schema()
        with legacy_stor.get_engine().connect() as conn:
            insp = inspect(conn)
            assert insp.has_table("alembic_version")
            ver = conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
            assert ver == HEAD_REVISION
        assert legacy_stor.get_alembic_status()["up_to_date"] is True
    finally:
        legacy_stor.dispose()


def test_cli_db_alembic_commands_and_doctor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import sys

    monkeypatch.setenv("SOCLENS_SETTINGS_FILE", str(tmp_path / "settings.json"))
    ws = tmp_path / "ws"
    ws.mkdir()

    monkeypatch.setattr(sys, "argv", ["soclens", "--json", "db", "current", "--workspace", str(ws)])
    rc_cur = cli_main()
    assert rc_cur in (0, None)
    cur_data = json.loads(capsys.readouterr().out)
    assert cur_data["ok"] is True
    assert cur_data["current_revision"] == HEAD_REVISION
    assert cur_data["up_to_date"] is True

    monkeypatch.setattr(sys, "argv", ["soclens", "--json", "db", "history", "--workspace", str(ws)])
    rc_hist = cli_main()
    assert rc_hist in (0, None)
    hist_data = json.loads(capsys.readouterr().out)
    assert hist_data["ok"] is True
    assert len(hist_data["revisions"]) >= 2

    monkeypatch.setattr(sys, "argv", ["soclens", "--json", "db", "migrate", "--workspace", str(ws)])
    rc_mig = cli_main()
    assert rc_mig in (0, None)
    mig_data = json.loads(capsys.readouterr().out)
    assert mig_data["ok"] is True
    assert mig_data["current_revision"] == HEAD_REVISION

    doc = run_doctor_checks(workspace_dir=ws)
    db_chk = next(c for c in doc["checks"] if c["name"] == "database")
    assert db_chk["ok"] is True
    assert db_chk["alembic_current"] == HEAD_REVISION
    assert db_chk["alembic_up_to_date"] is True
