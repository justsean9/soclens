"""Comprehensive unit & integration tests for soclens/storage.py and M2 store adapters."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import event, text

from soclens.agent.audit import AuditEntry, AuditLogStore
from soclens.agent.orchestrator import InvestigationResult
from soclens.agent.policy import AIPolicyStore
from soclens.core_config.settings import clear_session_overrides, invalidate_settings_cache
from soclens.events import AlertCacheStore, EventAIStore, UniqueEvent
from soclens.storage_repos import (
    DatabaseConfig,
    SOCLearningStore,
    StorageManager,
    test_db_connection,
)
from tests.db_test_helpers import install_mock_db_drivers, make_sample_ca_cert_pem


@pytest.fixture
def isolated_db_ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("SOCLENS_HOME", str(ws))
    monkeypatch.setenv("SOCLENS_SETTINGS_FILE", str(tmp_path / "settings.json"))
    for key in (
        "SOCLENS_DB_BACKEND",
        "SOCLENS_DB_DSN",
        "DATABASE_URL",
        "SOCLENS_DB_PASSWORD",
        "SOCLENS_WORKSTATION_ID",
        "SOCLENS_PROFILE",
        "SOCLENS_ANALYST_ID",
    ):
        monkeypatch.delenv(key, raising=False)
    clear_session_overrides()
    invalidate_settings_cache()
    return ws


def test_default_sqlite_wal_busy_timeout_and_repr_masking(isolated_db_ws: Path) -> None:
    cfg = DatabaseConfig(
        backend="postgres",
        host="db.soc.internal",
        port=5432,
        database="soclens",
        username="soc_user",
        password="SuperSecretDbPassword99",
    )
    rep = repr(cfg)
    assert "SuperSecretDbPassword99" not in rep
    assert "db.soc.internal" in rep

    sqlite_cfg = DatabaseConfig(sqlite_path=isolated_db_ws / ".soclens_cache" / "soclens.db")
    assert isinstance(sqlite_cfg.sqlite_path, Path)
    assert sqlite_cfg.retention_days == 90

    storage = StorageManager(sqlite_cfg)
    storage.ensure_schema()
    assert sqlite_cfg.sqlite_path.is_file()

    with storage.get_engine().connect() as conn:
        journal = str(conn.execute(text("PRAGMA journal_mode")).scalar_one()).lower()
        busy = int(conn.execute(text("PRAGMA busy_timeout")).scalar_one())
        fk = int(conn.execute(text("PRAGMA foreign_keys")).scalar_one())
    assert journal == "wal"
    assert busy >= 5000
    assert fk == 1

    # Both module-level test_db_connection, static StorageManager.test_connection,
    # and instance storage.test_connection() must work.
    res_mod = test_db_connection(sqlite_cfg)
    res_cls = StorageManager.test_connection(sqlite_cfg)
    res_inst = storage.test_connection()
    assert res_mod["ok"] is True and res_mod["dialect"] == "sqlite"
    assert res_cls["ok"] is True and res_cls["dialect"] == "sqlite"
    assert res_inst["ok"] is True and res_inst["dialect"] == "sqlite"


def test_sqlite_fts5_search_and_adversarial_queries(isolated_db_ws: Path) -> None:
    db_path = isolated_db_ws / ".soclens_cache" / "soclens.db"
    storage = StorageManager(DatabaseConfig(sqlite_path=db_path))
    storage.ensure_schema()

    with sqlite3.connect(db_path) as conn:
        sqls = [
            str(r[0] or "").lower()
            for r in conn.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL").fetchall()
        ]
    assert any("alerts_history_fts" in s and "fts5" in s for s in sqls)
    assert any("soc_learnings_fts" in s and "fts5" in s for s in sqls)

    storage.upsert_alerts_snapshot(
        "es_notables_24h",
        [
            {
                "finding_id": "es-fts-1",
                "rule_name": "Kerberoasting TGS Anomaly CVE-2024-3094",
                "src_ip": "10.20.30.40",
                "summary": r"C:\Windows\System32\cmd.exe invoked from Office",
            },
            {
                "finding_id": "es-fts-2",
                "rule_name": "Routine Healthcheck",
                "src_ip": "10.20.30.99",
            },
        ],
    )
    storage.upsert_learning(
        title="Windows Cmd Path",
        content=r"Monitor C:\Windows\System32\cmd.exe spawning from winword.exe.",
        category="environment_fact",
        source="manual_learn",
        status="active",
    )

    assert storage.search_alerts_history("") == []
    assert storage.search_alerts_history("   \n\t ") == []
    assert storage.search_learnings("   ") == []

    hits = storage.search_alerts_history("Kerberoasting", limit=10)
    assert len(hits) == 1
    assert hits[0]["alert_id"] == "es-fts-1"

    for nasty in (
        'OR "1=1" -- ; DROP TABLE alerts;',
        "CVE-2024-3094 AND (foo OR *)",
        r"C:\Windows\System32\cmd.exe",
        '"""unbalanced((brackets',
    ):
        assert isinstance(storage.search_alerts_history(nasty, limit=10), list)
        assert isinstance(storage.search_learnings(nasty, limit=10), list)

    assert storage.search_alerts_history("CVE-2024-3094", limit=10)
    assert storage.search_learnings("cmd.exe", limit=10)


def test_sqlite_concurrent_threads_and_ioc_extraction(isolated_db_ws: Path) -> None:
    db_path = isolated_db_ws / ".soclens_cache" / "soclens.db"
    storage = StorageManager(DatabaseConfig(sqlite_path=db_path))
    storage.ensure_schema()

    errors: list[BaseException] = []

    def _worker(tid: int) -> None:
        try:
            for idx in range(3):
                ip = f"198.51.100.{tid * 10 + idx + 1}"
                storage.upsert_alerts_snapshot(
                    "rf_alerts_24h",
                    [{"id": f"rf-{tid}-{idx}", "title": f"Beacon to {ip}", "src_ip": ip}],
                )
                storage.search_alerts_history(ip, limit=5)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15.0)

    assert not errors
    assert storage.lookup_ioc_sightings("198.51.100.1")

    # Case-insensitive IOC/CVE sightings
    storage.upsert_ioc_sighting(
        indicator="CVE-2024-3094",
        indicator_type="cve",
        source="rf_alerts_24h",
        event_key="rf_alert:default:rf-1",
    )
    storage.upsert_ioc_sighting(
        indicator="cve-2024-3094",
        indicator_type="cve",
        source="es_notables_24h",
        event_key="splunk_es:default:es-1",
    )
    rows = storage.lookup_ioc_sightings("CVE-2024-3094")
    assert len(rows) == 2


def test_legacy_migration_idempotent_and_corrupt_survival(isolated_db_ws: Path) -> None:
    cache_dir = isolated_db_ws / ".soclens_cache"
    alerts_dir = cache_dir / "alerts"
    alerts_dir.mkdir(parents=True, exist_ok=True)

    (alerts_dir / "rf_alerts_24h.json").write_text(
        json.dumps(
            {
                "source": "rf_alerts_24h",
                "fetched_at": time.time() - 60,
                "items": [
                    {
                        "id": "rf-mig-1",
                        "title": "Migrated C2 203.0.113.42 CVE-2024-3094",
                        "api_key": "sk-proj-secretvaluemustredact1234",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (alerts_dir / "s1_threats_24h.json").write_text("{corrupt json", encoding="utf-8")
    (alerts_dir / "es_notables_24h.json").write_text("", encoding="utf-8")

    (cache_dir / "event_ai_panels.json").write_text(
        json.dumps(
            {
                "version": 1,
                "events": {
                    "rf_alert:default:rf-mig-1": {
                        "event": {
                            "event_key": "rf_alert:default:rf-mig-1",
                            "source_kind": "rf_alert",
                            "native_id": "rf-mig-1",
                            "title": "Migrated C2",
                        },
                        "panels": [
                            {
                                "entry_id": "panel-mig-1",
                                "run_id": "run-mig-1",
                                "timestamp": "2026-11-26T12:00:00Z",
                                "mode": "ask_only",
                                "provider": "ollama",
                                "model": "llama3.2",
                                "question": "Check",
                                "answer_markdown": "Authorization: Bearer raw-mig-secret-999",
                                "status": "completed",
                            }
                        ],
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    (cache_dir / "ai_policy.json").write_text(
        json.dumps({"max_tool_steps": 27, "disabled_tools": ["osint_enrich_target"]}),
        encoding="utf-8",
    )
    good_audit = json.dumps(
        {
            "entry_id": "aud-mig-1",
            "timestamp": "2026-11-26T12:00:00Z",
            "run_id": "run-mig-1",
            "event_key": "rf_alert:default:rf-mig-1",
            "provider": "ollama",
            "mode": "ask_only",
            "event_type": "decision",
            "reason": "Bearer audit-mig-secret-999",
        }
    )
    bad_type_audit = json.dumps(
        {
            "entry_id": "aud-bad-type",
            "timestamp": "2026-11-26T12:00:00Z",
            "event_type": "invalid_event_type",
        }
    )
    (cache_dir / "ai_audit.jsonl").write_text(
        f"{good_audit}\n{{bad json line\n{bad_type_audit}\n",
        encoding="utf-8",
    )

    db_path = cache_dir / "soclens.db"
    storage = StorageManager(DatabaseConfig(sqlite_path=db_path))
    storage.ensure_schema()

    c1 = storage.migrate_legacy_files(cache_dir)
    assert c1["alerts_sources"] == 1
    assert c1["panels"] == 1
    assert c1["policies"] == 1
    assert c1["audits"] == 1

    # Idempotent second pass
    storage.migrate_legacy_files(cache_dir)
    assert len(storage.get_event_panels("rf_alert:default:rf-mig-1")) == 1
    assert len(storage.query_audit_entries(event_key="rf_alert:default:rf-mig-1")) == 1
    assert storage.lookup_ioc_sightings("203.0.113.42")
    assert storage.lookup_ioc_sightings("cve-2024-3094")
    assert AIPolicyStore(storage=storage).load().max_tool_steps == 27

    storage.get_engine().dispose()
    raw_bytes = db_path.read_bytes().decode("latin-1", errors="ignore")
    for leaked in ("sk-proj-secretvaluemustredact1234", "raw-mig-secret-999", "audit-mig-secret-999"):
        assert leaked not in raw_bytes


def test_retention_boundaries_and_protected_learnings(isolated_db_ws: Path) -> None:
    storage = StorageManager(DatabaseConfig(sqlite_path=isolated_db_ws / ".soclens_cache" / "soclens.db"))
    storage.ensure_schema()
    now = datetime.now(UTC)

    ts_89d = now - timedelta(days=89)
    ts_91d = now - timedelta(days=91)
    storage.upsert_alerts_snapshot(
        "es_notables_24h",
        [{"finding_id": "es-89d", "rule_name": "Keep 89d", "time": ts_89d.strftime("%Y-%m-%dT%H:%M:%SZ")}],
        fetched_at=ts_89d.timestamp(),
    )
    storage.upsert_alerts_snapshot(
        "es_notables_24h",
        [{"finding_id": "es-91d", "rule_name": "Prune 91d", "time": ts_91d.strftime("%Y-%m-%dT%H:%M:%SZ")}],
        fetched_at=ts_91d.timestamp(),
    )
    base_entry = storage.upsert_learning(
        title="Base Seed Fact",
        content="Must never be pruned",
        source="base_seed",
        status="active",
        created_at=ts_91d.timestamp(),
        updated_at=ts_91d.timestamp(),
    )
    pinned_entry = storage.upsert_learning(
        title="Pinned Fact",
        content="Also must never be pruned",
        source="manual_learn",
        status="active",
        pinned=True,
        created_at=ts_91d.timestamp(),
        updated_at=ts_91d.timestamp(),
    )

    storage.prune_expired(retention_days=90)
    assert storage.search_alerts_history("Keep 89d")
    assert not storage.search_alerts_history("Prune 91d")
    assert storage.get_learning(base_entry["id"]) is not None
    assert storage.get_learning(pinned_entry["id"]) is not None

    ts_23h = now - timedelta(hours=23)
    ts_25h = now - timedelta(hours=25)
    storage.upsert_alerts_snapshot(
        "es_notables_24h",
        [{"finding_id": "es-23h", "rule_name": "Keep 23h", "time": ts_23h.strftime("%Y-%m-%dT%H:%M:%SZ")}],
        fetched_at=ts_23h.timestamp(),
    )
    storage.upsert_alerts_snapshot(
        "es_notables_24h",
        [{"finding_id": "es-25h", "rule_name": "Prune 25h", "time": ts_25h.strftime("%Y-%m-%dT%H:%M:%SZ")}],
        fetched_at=ts_25h.timestamp(),
    )
    storage.prune_expired(retention_days=1)
    assert storage.search_alerts_history("Keep 23h")
    assert not storage.search_alerts_history("Prune 25h")

    # retention_days=0 is a safe no-op
    res_zero = storage.prune_expired(retention_days=0)
    assert res_zero["alerts_history"] == 0
    assert storage.search_alerts_history("Keep 23h")


def test_postgres_mysql_dialects_tls_pooling_and_error_sanitization(
    isolated_db_ws: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    drivers = install_mock_db_drivers(monkeypatch)
    ca_file = isolated_db_ws / "ca.pem"
    ca_file.write_text(make_sample_ca_cert_pem(), encoding="utf-8")

    pw = "SuperSecretPw42!"
    pg_cfg = DatabaseConfig(
        backend="postgres",
        dsn=f"postgresql+pg8000://soc:{pw}@pg.internal.example:5432/soclens",
        ssl_mode="verify-full",
        ssl_ca=str(ca_file),
        pool_size=3,
        max_overflow=2,
    )
    pg_status = StorageManager.test_connection(pg_cfg)
    assert pg_status["ok"] is True
    assert pg_status["dialect"] == "postgres"
    assert drivers["postgres"].connect_calls[-1].get("sslmode") == "verify-full"
    assert drivers["postgres"].connect_calls[-1].get("sslrootcert") == str(ca_file)

    pg_stor = StorageManager(pg_cfg)
    pg_stor.ensure_schema()
    before_pg = len(drivers["postgres"].executed_sql)
    pg_stor.search_alerts_history("100%_test'quote", limit=5)
    pg_sql = "\n".join(s for s, _ in drivers["postgres"].executed_sql[before_pg:]).lower()
    assert "tsvector" in pg_sql and "ilike" in pg_sql
    assert "100%_test'quote" not in pg_sql

    mysql_cfg = DatabaseConfig(
        backend="mysql",
        dsn=f"mysql+pymysql://soc:{pw}@mysql.internal.example:3306/soclens",
        ssl_mode="verify-ca",
        ssl_ca=str(ca_file),
    )
    mysql_status = StorageManager.test_connection(mysql_cfg)
    assert mysql_status["ok"] is True
    assert mysql_status["dialect"] == "mysql"
    assert drivers["mysql"].connect_calls[-1]["ssl"]["ca"] == str(ca_file)

    mysql_stor = StorageManager(mysql_cfg)
    mysql_stor.ensure_schema()
    all_mysql = "\n".join(s for s, _ in drivers["mysql"].executed_sql).lower()
    assert "fulltext" in all_mysql
    before_my = len(drivers["mysql"].executed_sql)
    mysql_stor.search_alerts_history("PowerShell", limit=5)
    my_sql = "\n".join(s for s, _ in drivers["mysql"].executed_sql[before_my:]).lower()
    assert "match(" in my_sql or "match (" in my_sql

    # Error sanitization never leaks password
    drivers["postgres"].fail_on_connect = drivers["postgres"].OperationalError(
        f"password authentication failed for {pw}"
    )
    err_res = StorageManager.test_connection(pg_cfg)
    assert err_res["ok"] is False
    assert pw not in str(err_res["error"])
    drivers["postgres"].fail_on_connect = None

    with pytest.raises(ValueError):
        DatabaseConfig(backend="oracle", dsn=f"oracle://u:{pw}@host/orcl")
    with pytest.raises(ValueError):
        DatabaseConfig(backend="custom", dsn="")


def test_tls_min_version_enforcement_for_http_and_db(monkeypatch: pytest.MonkeyPatch) -> None:
    import ssl

    from soclens.platform.http_async import _build_ssl_context_or_bool
    from soclens.storage_repos.engine_factory import _build_ssl_context

    monkeypatch.delenv("SOCLENS_TLS_MIN_VERSION", raising=False)
    http_ctx = _build_ssl_context_or_bool(True)
    assert isinstance(http_ctx, ssl.SSLContext)
    assert http_ctx.minimum_version == ssl.TLSVersion.TLSv1_3
    assert _build_ssl_context_or_bool(False) is False

    db_ctx = _build_ssl_context(
        DatabaseConfig(
            backend="postgres",
            dsn="postgresql+pg8000://soc:pw@pg.internal.example:5432/soclens",
            ssl_mode="verify-full",
        )
    )
    assert db_ctx is not None
    assert db_ctx.minimum_version == ssl.TLSVersion.TLSv1_3

    monkeypatch.setenv("SOCLENS_TLS_MIN_VERSION", "1.2")
    http_ctx_12 = _build_ssl_context_or_bool(True)
    assert isinstance(http_ctx_12, ssl.SSLContext)
    assert http_ctx_12.minimum_version == ssl.TLSVersion.TLSv1_2


def test_store_adapters_scoping_and_learning_store_revisions(isolated_db_ws: Path) -> None:
    db_path = isolated_db_ws / ".soclens_cache" / "soclens.db"
    stor_a = StorageManager(
        DatabaseConfig(sqlite_path=db_path, workstation_id="ws-a", profile_name="p1", analyst_id="alice")
    )
    stor_b = StorageManager(
        DatabaseConfig(sqlite_path=db_path, workstation_id="ws-b", profile_name="p2", analyst_id="bob")
    )
    stor_a.ensure_schema()

    # Scoped policy & workspace layout
    pol_a = AIPolicyStore(storage=stor_a)
    pol_b = AIPolicyStore(storage=stor_b)
    pol_a.update(max_tool_steps=11)
    pol_b.update(max_tool_steps=42)
    assert pol_a.load().max_tool_steps == 11
    assert pol_b.load().max_tool_steps == 42

    stor_a.save_workspace_layout(mode="tiling", state={"active_workspace": 3})
    stor_b.save_workspace_layout(mode="tabbed", state={"active_workspace": 1})
    assert stor_a.load_workspace_layout()["mode"] == "tiling"
    assert stor_b.load_workspace_layout()["mode"] == "tabbed"

    # AlertCacheStore with storage: shared within same profile across workstations, isolated across profiles
    stor_a_peer = StorageManager(
        DatabaseConfig(sqlite_path=db_path, workstation_id="ws-peer", profile_name="p1", analyst_id="charlie")
    )
    ac = AlertCacheStore(cache_dir=isolated_db_ws / "alerts_cache", load_on_init=False, storage=stor_a)
    ac.put("es_notables_24h", [{"finding_id": "es-adp-1", "rule_name": "Shared Alert"}])
    assert stor_b.search_alerts_history("Shared Alert")
    ac_same_prof = AlertCacheStore(cache_dir=isolated_db_ws / "empty_alerts_p1", load_on_init=True, storage=stor_a_peer)
    assert ac_same_prof.get("es_notables_24h") is not None
    ac_other_prof = AlertCacheStore(cache_dir=isolated_db_ws / "empty_alerts_p2", load_on_init=True, storage=stor_b)
    assert ac_other_prof.get("es_notables_24h") is None

    # EventAIStore with storage: shared within same profile, isolated across profiles
    ev = UniqueEvent(
        event_key="splunk_es:default:es-adp-1",
        source_kind="splunk_es",
        native_id="es-adp-1",
        title="Shared Alert",
        severity="high",
    )
    ev_a = EventAIStore(storage=stor_a)
    ev_a.upsert_event(ev)
    ev_a.attach_ai_response(
        ev,
        InvestigationResult(
            run_id="r1",
            event_key=ev.event_key,
            mode="ask_only",
            provider="ollama",
            model="llama3.2",
            question="Summary",
            answer_markdown="Confirmed clean.",
            tool_calls=[],
            blocked_actions=[],
            status="completed",
        ),
    )
    ev_same_prof = EventAIStore(storage=stor_a_peer)
    assert ev_same_prof.has_investigation(ev.event_key) is True
    ev_b = EventAIStore(storage=stor_b)
    assert ev_b.has_investigation(ev.event_key) is False

    # AuditLogStore stamps analyst_id & workstation_id, scoped per profile
    aud_a = AuditLogStore(storage=stor_a)
    saved_aud = aud_a.append(
        AuditEntry(
            entry_id="aud-sc-1",
            timestamp="2026-11-26T12:00:00Z",
            run_id="run-sc-1",
            event_key=ev.event_key,
            provider="ollama",
            mode="ask_only",
            event_type="decision",
            reason="Tagged audit check",
        )
    )
    assert saved_aud.analyst_id == "alice"
    assert saved_aud.workstation_id == "ws-a"
    queried_same = stor_a_peer.query_audit_entries(event_key=ev.event_key)
    assert queried_same and queried_same[0].analyst_id == "alice"
    assert stor_b.query_audit_entries(event_key=ev.event_key) == []
    queried_all = stor_b.query_audit_entries(event_key=ev.event_key, profile_name="*")
    assert queried_all and queried_all[0].analyst_id == "alice"

    # SOCLearningStore revisions
    lstore = SOCLearningStore(stor_a)
    created = lstore.upsert(
        title="Revision Test",
        content="Initial content",
        category="environment_fact",
        source="manual_learn",
        status="active",
    )
    lstore.record_revision(
        learning_id=created["id"],
        action="create",
        actor="alice",
        new_content="Initial content",
        new_status="active",
        snapshot=created,
    )
    revs = lstore.get_revisions(created["id"])
    assert len(revs) == 1 and revs[0]["action"] == "create"


def test_event_panels_preserve_insertion_order_within_same_second(isolated_db_ws: Path) -> None:
    mgr = StorageManager(
        DatabaseConfig(sqlite_path=isolated_db_ws / ".soclens_cache" / "soclens.db")
    )
    mgr.ensure_schema()
    ev = {
        "event_key": "rf_alert::order-1",
        "source_kind": "rf_alert",
        "native_id": "order-1",
        "scope": "default",
        "title": "Same-second panel ordering",
        "severity": "high",
    }
    ts = "2026-11-26T23:59:59Z"
    mgr.add_event_panel(
        "rf_alert::order-1",
        {
            "entry_id": "zzzz-first",
            "run_id": "run-1",
            "timestamp": ts,
            "mode": "ask_only",
            "provider": "ollama",
            "model": "m",
            "question": "First?",
            "answer_markdown": "First answer",
        },
        event_dict=ev,
    )
    mgr.add_event_panel(
        "rf_alert::order-1",
        {
            "entry_id": "aaaa-second",
            "run_id": "run-2",
            "timestamp": ts,
            "mode": "full_investigation",
            "provider": "ollama",
            "model": "m",
            "question": "Second?",
            "answer_markdown": "Second answer",
        },
        event_dict=ev,
    )
    panels = mgr.get_event_panels("rf_alert::order-1")
    assert [p["entry_id"] for p in panels] == ["zzzz-first", "aaaa-second"]
    assert [p["mode"] for p in panels] == ["ask_only", "full_investigation"]
    mgr.dispose()


def test_db_and_wal_never_persist_dsn_or_vault_secrets_and_alert_cache_redacts(
    isolated_db_ws: Path,
) -> None:
    db_path = isolated_db_ws / ".soclens_cache" / "soclens.db"
    wal_path = Path(f"{db_path}-wal")
    mgr = StorageManager(DatabaseConfig(sqlite_path=db_path))
    mgr.ensure_schema()

    pg_pw = "DsnPgSecretPass88!"
    my_pw = "DsnMySqlSecretPass77!"
    vault_uri = "vault://secret/data/soclens/prod#db_password"
    hvs_tok = "hvs.CAESIJTestVaultServiceToken99999"

    mgr.upsert_alerts_snapshot(
        "es_notables_24h",
        [
            {
                "finding_id": "es-sec-1",
                "rule_name": "DB Credential Leak Check",
                "db_dsn": f"postgresql+pg8000://soc_user:{pg_pw}@pg.corp.example:5432/soclens",
                "vault_ref": vault_uri,
                "summary": (
                    f"mysql+pymysql://my_user:{my_pw}@mysql.corp.example:3306/soclens "
                    f"and vault:v1:{hvs_tok}"
                ),
            }
        ],
    )
    mgr.add_event_panel(
        "splunk_es:default:es-sec-1",
        {
            "entry_id": "panel-sec-1",
            "run_id": "run-sec-1",
            "timestamp": "2026-11-27T00:00:00Z",
            "mode": "ask_only",
            "provider": "ollama",
            "model": "llama3.2",
            "question": f"Check {vault_uri}",
            "answer_markdown": (
                f"postgresql+pg8000://soc_user:{pg_pw}@pg.corp.example:5432/soclens "
                f"token={hvs_tok}"
            ),
            "status": "completed",
        },
        event_dict={
            "event_key": "splunk_es:default:es-sec-1",
            "source_kind": "splunk_es",
            "native_id": "es-sec-1",
            "title": "Secret Leak Probe",
            "metadata": {"db_dsn": f"mysql+pymysql://u:{my_pw}@h:3306/db"},
        },
    )
    AuditLogStore(storage=mgr).append(
        AuditEntry(
            entry_id="aud-sec-1",
            timestamp="2026-11-27T00:00:00Z",
            run_id="run-sec-1",
            event_key="splunk_es:default:es-sec-1",
            provider="ollama",
            mode="ask_only",
            event_type="decision",
            reason=f"Saw {vault_uri} and {hvs_tok}",
            payload={
                "db_dsn": f"postgresql+pg8000://soc_user:{pg_pw}@pg.corp.example:5432/soclens",
                "vault_ref": vault_uri,
            },
        )
    )
    mgr.upsert_learning(
        title="DB DSN Hygiene",
        content=(
            f"Never store postgresql+pg8000://soc_user:{pg_pw}@pg.corp.example:5432/soclens "
            f"or mysql+pymysql://my_user:{my_pw}@mysql.corp.example:3306/soclens "
            f"or {vault_uri} or {hvs_tok}"
        ),
        category="environment_fact",
        source="manual_learn",
        status="active",
    )

    for probe_path in (db_path, wal_path):
        if probe_path.is_file():
            raw = probe_path.read_bytes().decode("latin-1", errors="ignore")
            for needle in (pg_pw, my_pw, "secret/data/soclens/prod", hvs_tok):
                assert needle not in raw, f"Leaked {needle!r} in {probe_path.name}"

    mgr.dispose()
    raw_post = db_path.read_bytes().decode("latin-1", errors="ignore")
    for needle in (pg_pw, my_pw, "secret/data/soclens/prod", hvs_tok):
        assert needle not in raw_post

    # AlertCacheStore.update_cached_item() must also redact before writing JSON to disk
    ac_dir = isolated_db_ws / "alerts_cache_sec"
    ac = AlertCacheStore(cache_dir=ac_dir, load_on_init=False)
    ac.put("rf_playbook_24h", [{"playbook_alert_id": "pb-1", "title": "Initial"}])
    updated = ac.update_cached_item(
        "rf_playbook_24h",
        "pb-1",
        item_updates={
            "db_dsn": f"postgresql+pg8000://soc_user:{pg_pw}@pg.corp.example:5432/soclens",
            "vault_ref": vault_uri,
        },
        detail={"secret_note": f"mysql+pymysql://my_user:{my_pw}@mysql.corp.example:3306/soclens {hvs_tok}"},
    )
    assert updated is True
    disk_json = (ac_dir / "rf_playbook_24h.json").read_text(encoding="utf-8")
    for needle in (pg_pw, my_pw, "secret/data/soclens/prod", hvs_tok):
        assert needle not in disk_json


def test_mysql_boolean_mode_cve_tokenization_and_snapshot_ioc_and_audit_idempotency(
    isolated_db_ws: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    drivers = install_mock_db_drivers(monkeypatch)
    mysql_cfg = DatabaseConfig(
        backend="mysql",
        dsn="mysql+pymysql://soc:pw@mysql.internal.example:3306/soclens",
    )
    mysql_stor = StorageManager(mysql_cfg)
    mysql_stor.ensure_schema()

    before = len(drivers["mysql"].executed_sql)
    mysql_stor.search_alerts_history("CVE-2024-3094", limit=5)
    mysql_stor.search_learnings("CVE-2024-3094", limit=5)
    queries = drivers["mysql"].executed_sql[before:]
    mq_params = [str(p.get("mq", "")) for _s, p in queries if isinstance(p, dict) and "mq" in p]
    assert len(mq_params) == 2
    for mq in mq_params:
        assert mq == "+CVE* +2024* +3094*"
        assert "-" not in mq
    mysql_stor.dispose()

    # Batch audit migration idempotency + snapshot IOC non-inflation on same fetched_at
    cache_dir = isolated_db_ws / ".soclens_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    audit_lines = [
        json.dumps(
            {
                "entry_id": f"aud-batch-{i}",
                "timestamp": "2026-11-27T00:00:00Z",
                "run_id": "run-batch",
                "event_key": "es::1",
                "provider": "ollama",
                "mode": "ask_only",
                "event_type": "decision",
                "reason": f"Batch entry {i}",
            }
        )
        for i in range(5)
    ]
    (cache_dir / "ai_audit.jsonl").write_text("\n".join(audit_lines) + "\n", encoding="utf-8")

    stor = StorageManager(DatabaseConfig(sqlite_path=cache_dir / "soclens.db"))
    stor.ensure_schema()
    m1 = stor.migrate_legacy_files(cache_dir)
    assert m1["audits"] == 5
    m2 = stor.migrate_legacy_files(cache_dir)
    assert m2["audits"] == 0
    assert len(stor.query_audit_entries(run_id="run-batch", limit=20)) == 5

    fixed_ts = time.time() - 30.0
    items = [{"finding_id": "es-idem-1", "rule_name": "IOC 198.51.100.77 CVE-2024-3094"}]
    stor.upsert_alerts_snapshot("es_notables_24h", items, fetched_at=fixed_ts)
    stor.upsert_alerts_snapshot("es_notables_24h", items, fetched_at=fixed_ts)
    s_same = stor.lookup_ioc_sightings("198.51.100.77")
    assert len(s_same) == 1
    assert s_same[0]["sighting_count"] == 1

    stor.upsert_alerts_snapshot("es_notables_24h", items, fetched_at=fixed_ts + 60.0)
    s_newer = stor.lookup_ioc_sightings("198.51.100.77")
    assert len(s_newer) == 1
    assert s_newer[0]["sighting_count"] == 2
    stor.dispose()


def test_database_url_dialect_inference_without_explicit_backend(
    isolated_db_ws: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from soclens.core_config.config import get_database_config

    drivers = install_mock_db_drivers(monkeypatch)

    pg_direct = DatabaseConfig(dsn="postgresql+pg8000://soc:pw@pg.internal:5432/soclens")
    assert pg_direct.effective_dialect() == "postgres"
    pg_res = test_db_connection(pg_direct)
    assert pg_res["ok"] is True
    assert pg_res["dialect"] == "postgres"
    assert "check_same_thread" not in drivers["postgres"].connect_calls[-1]

    my_direct = DatabaseConfig(dsn="mysql+pymysql://soc:pw@mysql.internal:3306/soclens")
    assert my_direct.effective_dialect() == "mysql"
    my_res = test_db_connection(my_direct)
    assert my_res["ok"] is True
    assert my_res["dialect"] == "mysql"

    monkeypatch.setenv("DATABASE_URL", "postgresql+pg8000://soc:pw@pg.internal:5432/soclens")
    env_cfg = get_database_config(workspace_dir=isolated_db_ws)
    assert env_cfg.backend == "postgres"
    assert env_cfg.effective_dialect() == "postgres"
    env_res = test_db_connection(env_cfg)
    assert env_res["ok"] is True
    assert env_res["dialect"] == "postgres"


def test_external_db_engines_set_bounded_connect_timeouts(
    isolated_db_ws: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    drivers = install_mock_db_drivers(monkeypatch)

    pg_cfg = DatabaseConfig(
        dsn="postgresql+pg8000://soc:pw@pg.internal:5432/soclens",
        pool_timeout=30.0,
    )
    pg_res = test_db_connection(pg_cfg)
    assert pg_res["ok"] is True
    assert float(drivers["postgres"].connect_calls[-1]["connect_timeout"]) == pytest.approx(15.0)

    my_cfg = DatabaseConfig(
        dsn="mysql+pymysql://soc:pw@mysql.internal:3306/soclens",
        pool_timeout=8.0,
    )
    my_res = test_db_connection(my_cfg)
    assert my_res["ok"] is True
    assert int(drivers["mysql"].connect_calls[-1]["connect_timeout"]) == 8


def test_storage_postgres_writes_do_not_block_concurrent_reads(
    isolated_db_ws: Path,
) -> None:
    """Verify non-sqlite dialects do not serialize all reads/writes behind _write_lock."""
    db_path = isolated_db_ws / "conc.db"
    stor = StorageManager(DatabaseConfig(sqlite_path=db_path))
    stor.ensure_schema()
    stor.create_or_update_user_profile("alice", password="valid-password-123")

    # Simulate external Postgres dialect after schema setup (testing Python lock topology only)
    stor._dialect = "postgres"
    entered = threading.Event()
    release = threading.Event()
    writer_err: list[BaseException] = []

    def _slow_writer() -> None:
        try:
            def _tx(sess: object) -> None:
                entered.set()
                release.wait(timeout=5.0)

            stor._run_write_tx(_tx)  # type: ignore[arg-type]
        except BaseException as exc:
            writer_err.append(exc)

    th = threading.Thread(target=_slow_writer, daemon=True)
    th.start()
    try:
        assert entered.wait(timeout=2.0)
        t0 = time.monotonic()
        assert stor.has_user_profile("alice") is True
        elapsed = time.monotonic() - t0
        assert elapsed < 1.0
    finally:
        release.set()
        th.join(timeout=3.0)
        stor._dialect = "sqlite"
        stor.dispose()
    assert not writer_err


def test_bulk_alert_snapshot_audit_batch_and_consolidated_readers(
    isolated_db_ws: Path,
) -> None:
    """Verify bulk ON CONFLICT upserts, bounded SQL counts, FTS search, and single-session bundles."""
    cache_dir = isolated_db_ws / ".soclens_cache"
    stor = StorageManager(DatabaseConfig(sqlite_path=cache_dir / "bulk.db"))
    stor.ensure_schema()
    engine = stor.get_engine()

    sql_statements: list[str] = []

    def _count_sql(
        _conn: object,
        _cursor: object,
        statement: str,
        _params: object,
        _ctx: object,
        _executemany: bool,
    ) -> None:
        sql_statements.append(statement)

    event.listen(engine, "before_cursor_execute", _count_sql)
    try:
        fixed_ts = time.time() - 60.0
        alerts = [
            {
                "id": f"es-{i}",
                "title": f"Notable {i} host 10.0.{i // 20}.{(i % 20) + 1} CVE-2026-10{i:02d}",
                "severity": "high",
                "status": "New",
                "triggered": fixed_ts - i,
            }
            for i in range(50)
        ]
        # Include an intentional duplicate id to prove Python dedupe prevents ON CONFLICT cardinality failure
        alerts.append({**alerts[0], "title": "Notable 0 updated host 10.0.0.1 CVE-2026-1000"})

        sql_statements.clear()
        written = stor.upsert_alerts_snapshot(
            "es_notables_24h",
            alerts,
            timeframe="last_24h",
            meta={"details": {"es-0": {"note": "check"}}},
            fetched_at=fixed_ts,
        )
        assert written == 51
        assert len(sql_statements) <= 12

        # Repeated same fetched_at preserves IOC count; FTS picks up updated title
        stor.upsert_alerts_snapshot("es_notables_24h", alerts, fetched_at=fixed_ts)
        s_same = stor.lookup_ioc_sightings("10.0.0.1")
        assert s_same and s_same[0]["sighting_count"] == 1
        assert stor.search_alerts_history("Notable 0 updated", source="es_notables_24h")

        # Newer fetched_at increments sighting count
        stor.upsert_alerts_snapshot("es_notables_24h", alerts, fetched_at=fixed_ts + 30.0)
        s_newer = stor.lookup_ioc_sightings("10.0.0.1")
        assert s_newer and s_newer[0]["sighting_count"] == 2

        # Batch audit inserts + bounded count
        sql_statements.clear()
        batch_entries = [
            AuditEntry(
                entry_id=f"batch-{i // 2}" if i < 4 else f"batch-{i}",
                timestamp=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                run_id="",
                event_key="",
                provider="web_ui",
                mode="analyst",
                event_type="ui_click",
                tool_name="btnTest",
                allowed=True,
                reason=f"Click {i}",
            )
            for i in range(20)
        ]
        stor.append_audit_entries(batch_entries)
        assert len(sql_statements) <= 4
        assert stor.count_audit_entries(limit=10) == 10
        assert stor.count_audit_entries(limit=500) == 18

        # Bulk controlled settings push
        sql_statements.clear()
        stor.push_admin_controlled_settings(
            {f"setting_{i}": f"val-{i}" for i in range(15)},
            updated_by="admin",
            category="ai_control",
        )
        # 1 bulk upsert + 1 get_admin_controlled_settings read (+ BEGIN/COMMIT overhead)
        assert len(sql_statements) <= 6

        # Consolidated metadata & profile bundle helpers
        stor.create_or_update_user_profile("sean", password="user-secret-pw-123", display_name="Sean")
        _, dek = stor.verify_and_unlock_user("sean", "user-secret-pw-123") or (None, None)
        assert dek is not None
        stor.set_user_credential(
            "sean",
            profile_name="default",
            service="sentinelone",
            instance_id="primary",
            secrets_dict={"api_token": "s1-secret-tok"},
            dek=dek,
        )
        stor.set_user_credential(
            "sean",
            profile_name="prod",
            service="splunk",
            instance_id="primary",
            username="sean",
            secrets_dict={"token": "sp-secret-tok"},
            dek=dek,
        )
        stor.upsert_rf_user_mapping(
            "sean",
            rf_user_id="uhash:1",
            rf_email="sean@example.com",
            source="manual",
            locked=True,
        )

        meta_snap = stor.get_runtime_status_metadata("sean", profile_name="default")
        assert meta_snap["any_user_password_configured"] is True
        assert meta_snap["user_cred_db_count"] == 1
        assert [p["analyst_id"] for p in meta_snap["known_user_profiles"]] == ["sean"]

        bundle = stor.get_user_profile_bundle("sean", profile_name="default")
        assert bundle["profile"] is not None
        assert bundle["profile"]["analyst_id"] == "sean"
        assert len(bundle["raw_creds"]) == 1
        assert len(bundle["other_profiles_with_credentials"]) == 1
        assert bundle["rf_user_mapping"] is not None

        # include_messages=False skips querying/loading thread messages
        t = stor.create_freeform_thread(title="Presence Check", owner_id="sean")
        stor.append_freeform_message(t["id"], role="user", content="hello")
        light_t = stor.get_freeform_thread(t["id"], viewer_id="sean", include_messages=False)
        assert light_t is not None
        assert light_t["messages"] == []

        # get_cluster_status_snapshot consolidates leases, snapshots, and live states
        stor.upsert_live_chat_state(
            scope_type="freeform",
            scope_id=t["id"],
            actor_id="sean",
            client_id="tab-1",
            kind="typing",
        )
        cl_snap = stor.get_cluster_status_snapshot()
        assert "es_notables_24h" in cl_snap["alert_snapshots"]
        assert len(cl_snap["live_states"]) == 1
    finally:
        event.remove(engine, "before_cursor_execute", _count_sql)
        stor.dispose()


def test_snapshot_versions_event_panels_map_and_queue_alias_bundle(
    isolated_db_ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify metadata-first cache hydration, batch EventAI panels map, and queue alias bundle."""
    cache_dir = isolated_db_ws / ".soclens_cache"
    stor = StorageManager(DatabaseConfig(sqlite_path=cache_dir / "batch_readers.db"))
    stor.ensure_schema()
    try:
        fixed_ts = time.time() - 30.0
        stor.upsert_alerts_snapshot(
            "es_notables_24h",
            [{"id": "es-1", "rule_name": "Rule 1", "_time": fixed_ts}],
            timeframe="last_24h",
            fetched_at=fixed_ts,
        )
        stor.upsert_alerts_snapshot(
            "rf_alerts_24h",
            [{"id": "rf-1", "title": "RF 1", "triggered": fixed_ts}],
            timeframe="last_24h",
            fetched_at=fixed_ts,
        )

        vers = stor.list_alert_snapshot_versions(["es_notables_24h", "rf_alerts_24h"])
        assert set(vers) == {"es_notables_24h", "rf_alerts_24h"}
        assert abs(vers["es_notables_24h"]["fetched_at"] - fixed_ts) < 1e-4

        multi = stor.get_alerts_snapshots(["es_notables_24h", "rf_alerts_24h"])
        assert len(multi["es_notables_24h"]["items"]) == 1
        assert len(multi["rf_alerts_24h"]["items"]) == 1

        ac = AlertCacheStore(cache_dir / "alerts", load_on_init=True, storage=stor)
        payload_reads = 0
        orig_multi = stor.get_alerts_snapshots
        orig_single = stor.get_alerts_snapshot

        def _count_multi(*args: object, **kwargs: object) -> dict[str, dict[str, object]]:
            nonlocal payload_reads
            payload_reads += 1
            return orig_multi(*args, **kwargs)  # type: ignore[arg-type]

        def _count_single(*args: object, **kwargs: object) -> dict[str, object] | None:
            nonlocal payload_reads
            payload_reads += 1
            return orig_single(*args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(stor, "get_alerts_snapshots", _count_multi)
        monkeypatch.setattr(stor, "get_alerts_snapshot", _count_single)
        # In-memory cache already matches DB version -> zero full snapshot transfers
        assert ac.refresh_from_storage() == []
        assert payload_reads == 0

        # Newer timestamp in DB -> fetches ONLY that stale source in batch
        stor.upsert_alerts_snapshot(
            "es_notables_24h",
            [{"id": "es-1", "rule_name": "Rule 1", "_time": fixed_ts}, {"id": "es-2", "rule_name": "Rule 2", "_time": fixed_ts + 5}],
            timeframe="last_7d",
            fetched_at=fixed_ts + 10.0,
        )
        refreshed = ac.refresh_from_storage()
        assert refreshed == ["es_notables_24h"]
        assert payload_reads == 1

        # Batch event_ai_panels map via StorageManager and EventAIStore
        tracker = EventAIStore(storage=stor)
        ev1 = UniqueEvent(
            event_key="splunk_es::default::es-1",
            source_kind="splunk_es",
            native_id="es-1",
            scope="default",
            title="Rule 1",
            timestamp="2026-11-30T00:00:00Z",
            severity="high",
            status="New",
        )
        ev2 = UniqueEvent(
            event_key="rf_alert::default::rf-1",
            source_kind="rf_alert",
            native_id="rf-1",
            scope="default",
            title="RF 1",
            timestamp="2026-11-30T00:00:00Z",
            severity="medium",
            status="New",
        )
        res_ok = InvestigationResult(
            run_id="r-1",
            event_key=ev1.event_key,
            mode="ask_only",
            provider="gemini",
            model="gemini-test",
            question="Triage?",
            answer_markdown="Benign",
            tool_calls=[],
            blocked_actions=[],
            status="completed",
        )
        tracker.upsert_event(ev1)
        tracker.attach_ai_response(ev1, res_ok)
        pmap = tracker.get_panels_map([ev1.event_key, ev2.event_key, "missing::key"])
        assert len(pmap[ev1.event_key]) == 1
        assert pmap[ev2.event_key] == []
        assert pmap["missing::key"] == []

        # Single-session queue alias bundle
        stor.create_or_update_user_profile("sean", password="user-secret-pw-123", display_name="Sean", splunk_es_user="sean_es")
        _, dek = stor.verify_and_unlock_user("sean", "user-secret-pw-123") or (None, None)
        assert dek is not None
        stor.set_user_credential(
            "sean",
            profile_name="default",
            service="splunk",
            instance_id="primary",
            username="sean_es_cred",
            secrets_dict={"token": "es-tok"},
            dek=dek,
        )
        stor.upsert_rf_user_mapping("sean", rf_user_id="uhash:99", source="manual")
        qbundle = stor.get_queue_alias_bundle(profile_name="default")
        assert any(p["analyst_id"] == "sean" for p in qbundle["user_profiles"])
        assert any(m["rf_user_id"] == "uhash:99" for m in qbundle["rf_user_mappings"])
        assert any(c["username"] == "sean_es_cred" for c in qbundle["user_credential_usernames"])
    finally:
        stor.dispose()


def test_attach_idle_pre_ping_skips_active_and_recycles_stale(tmp_path: Path) -> None:
    """Idle-aware pre-ping skips SELECT 1 on active checkouts and recycles failed idle connections."""
    from sqlalchemy import create_engine
    from sqlalchemy.pool import QueuePool

    from soclens.storage_repos import _attach_idle_pre_ping

    db_file = tmp_path / "idle_ping.db"
    eng = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        poolclass=QueuePool,
        pool_size=2,
        pool_pre_ping=False,
        future=True,
    )
    _attach_idle_pre_ping(eng, idle_seconds=30.0)
    pings: list[bool] = []
    ping_result = True
    orig_do_ping = eng.dialect.do_ping

    def _mock_do_ping(dbapi_conn: object) -> bool:
        pings.append(ping_result)
        return bool(ping_result and orig_do_ping(dbapi_conn))

    eng.dialect.do_ping = _mock_do_ping  # type: ignore[method-assign]
    try:
        # 1. Rapid active checkouts skip do_ping completely
        for _ in range(5):
            with eng.connect() as conn:
                conn.execute(text("SELECT 1")).scalar()
        assert pings == []

        # 2. Simulate idle checkout (>30s) with healthy ping -> runs 1 ping
        raw_conn = eng.connect()
        rec = raw_conn.connection._connection_record
        raw_conn.close()
        rec.info["_soclens_last_ok_at"] = time.monotonic() - 45.0
        with eng.connect() as conn:
            conn.execute(text("SELECT 1")).scalar()
        assert pings == [True]

        # 3. Simulate stale socket returning False on first ping -> invalidates & reconnects cleanly
        pings.clear()
        ping_result = False
        with eng.connect() as conn:
            rec2 = conn.connection._connection_record
        rec2.info["_soclens_last_ok_at"] = time.monotonic() - 45.0
        ping_result = False

        calls = 0

        def _fail_once_ping(dbapi_conn: object) -> bool:
            nonlocal calls
            calls += 1
            if calls == 1:
                pings.append(False)
                return False
            pings.append(True)
            return orig_do_ping(dbapi_conn)

        eng.dialect.do_ping = _fail_once_ping  # type: ignore[method-assign]
        with eng.connect() as conn:
            assert conn.execute(text("SELECT 1")).scalar() == 1
        assert pings[0] is False
    finally:
        eng.dispose()


def test_sqlite_wal_checkpoint_throttled_and_reads_skip_checkpoint(isolated_db_ws: Path) -> None:
    db_path = isolated_db_ws / ".soclens_cache" / "soclens.db"
    storage = StorageManager(DatabaseConfig(sqlite_path=db_path))
    storage.ensure_schema()

    ckpts: list[str] = []
    eng = storage.get_engine()

    @event.listens_for(eng, "before_cursor_execute")
    def _track_ckpt(_conn, _cur, statement, _params, _ctx, _many) -> None:
        if "wal_checkpoint" in str(statement).lower():
            ckpts.append(str(statement))

    try:
        # Read operations must never execute PRAGMA wal_checkpoint
        ckpts.clear()
        for _ in range(8):
            storage.list_ai_runs(include_details=False)
            storage.get_live_sync_watermark(viewer_id="alice")
            storage.get_runtime_status_metadata("alice")
            storage.list_freeform_threads(viewer_id="alice")
        assert ckpts == []

        # Rapid writes throttle passive WAL checkpoints instead of running one per commit
        ckpts.clear()
        storage._last_wal_ckpt_at = 0.0
        for idx in range(5):
            storage.upsert_ai_run(
                run_id=f"run-ckpt-{idx}",
                scope_type="freeform",
                scope_id="t-1",
                status="running",
            )
        assert len(ckpts) == 1

        # dispose() runs one final forced WAL checkpoint cleanly
        ckpts.clear()
        storage.dispose()
        assert len(ckpts) == 1
    finally:
        storage.dispose()


def test_list_ai_runs_lightweight_and_batch_scope_resolution(isolated_db_ws: Path) -> None:
    db_path = isolated_db_ws / ".soclens_cache" / "soclens.db"
    storage = StorageManager(DatabaseConfig(sqlite_path=db_path, analyst_id="alice"))
    storage.ensure_schema()
    try:
        t_priv = storage.create_freeform_thread(title="Alice Private", owner_id="alice", is_shared=False)
        t_pub = storage.create_freeform_thread(title="Shared Hunt", owner_id="alice", is_shared=True)
        storage.create_queue_item_chat("es::item-1", chat_id="q-2", title="Secondary Triage", created_by="alice")

        long_partial = "A" * 2400 + "::TAIL_PREVIEW"
        storage.upsert_ai_run(
            run_id="run-active-big",
            scope_type="freeform",
            scope_id=t_pub["id"],
            actor_id="alice",
            status="running",
            phase="Streaming",
            thinking_steps=["step 1", "step 2"],
            tool_calls=[{"tool": "rf_lookup_ioc", "status": "ok"}],
            partial_content=long_partial,
        )
        storage.upsert_ai_run(
            run_id="run-done-big",
            scope_type="freeform",
            scope_id=t_priv["id"],
            actor_id="alice",
            status="completed",
            phase="Completed",
            thinking_steps=["old step"],
            tool_calls=[{"tool": "splunk_search", "status": "ok"}],
            partial_content="B" * 2400,
            completed_at=time.time(),
        )
        storage.upsert_ai_run(
            run_id="run-q-1",
            scope_type="queue",
            scope_id="es::item-1",
            sub_id="q-2",
            actor_id="alice",
            status="running",
        )

        assert storage.get_ai_run_status("run-active-big") == "running"
        assert storage.get_ai_run_status("run-done-big") == "completed"
        assert storage.get_ai_run_status("missing-run") == ""

        compact = {r["run_id"]: r for r in storage.list_ai_runs(include_details=False)}
        assert compact["run-active-big"]["step_count"] == 3
        assert compact["run-active-big"]["partial_content"].endswith("::TAIL_PREVIEW")
        assert len(compact["run-active-big"]["partial_content"]) <= 1200
        assert compact["run-active-big"]["thinking_steps"] == []
        assert compact["run-done-big"]["partial_content"] == ""
        assert compact["run-done-big"]["thinking_steps"] == []

        full = {r["run_id"]: r for r in storage.list_ai_runs(include_details=True)}
        assert len(full["run-done-big"]["partial_content"]) == 2400
        assert full["run-done-big"]["thinking_steps"] == ["old step"]

        raw_list = [full["run-active-big"], full["run-done-big"], full["run-q-1"]]
        bob_scopes = storage.resolve_ai_run_scopes(raw_list, viewer_id="bob")
        assert bob_scopes == [
            (True, "Shared Hunt"),
            (False, ""),
            (True, "Secondary Triage"),
        ]
        alice_scopes = storage.resolve_ai_run_scopes(raw_list, viewer_id="alice")
        assert alice_scopes[1] == (True, "Alice Private")
    finally:
        storage.dispose()


def test_event_ai_panel_thinking_steps_persistence_and_legacy_migration(
    tmp_path: Path,
) -> None:
    """Verify legacy event_ai_panels tables get thinking_json migrated and EventAIPanelEntry persists thinking_steps safely."""
    import sqlite3

    from soclens.agent.orchestrator import InvestigationResult
    from soclens.events import EventAIStore, UniqueEvent

    db_path = tmp_path / "legacy_panels_thinking.db"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE event_ai_panels (
            entry_id VARCHAR(128) PRIMARY KEY,
            event_key VARCHAR(512) NOT NULL,
            run_id VARCHAR(128) NOT NULL DEFAULT '',
            panel_timestamp VARCHAR(64) NOT NULL DEFAULT '',
            created_at FLOAT NOT NULL DEFAULT 0,
            mode VARCHAR(64) NOT NULL DEFAULT 'ask_only',
            provider VARCHAR(64) NOT NULL DEFAULT '',
            model VARCHAR(128) NOT NULL DEFAULT '',
            question TEXT NOT NULL DEFAULT '',
            answer_markdown TEXT NOT NULL DEFAULT '',
            tool_calls_json TEXT NOT NULL DEFAULT '[]',
            blocked_actions_json TEXT NOT NULL DEFAULT '[]',
            status VARCHAR(64) NOT NULL DEFAULT 'completed',
            auto_triggered BOOLEAN NOT NULL DEFAULT 0,
            error TEXT NOT NULL DEFAULT ''
        )
        """
    )
    conn.commit()
    conn.close()

    storage = StorageManager(DatabaseConfig(sqlite_path=db_path, analyst_id="alice"))
    storage.ensure_schema()
    try:
        store = EventAIStore(storage=storage)
        ev = UniqueEvent(
            event_key="splunk_es::default::ev-think-1",
            source_kind="splunk_es",
            native_id="ev-think-1",
            scope="default",
            title="Test Thinking Persistence",
        )
        inv_res = InvestigationResult(
            run_id="run-oai-think-1",
            event_key=ev.event_key,
            mode="full_investigation",
            provider="openai",
            model="gpt-4o",
            question="Investigate alert",
            answer_markdown="VERDICT: Benign Positive",
            tool_calls=[{"tool_name": "rf_lookup_ioc", "ok": True}],
            blocked_actions=[],
            status="completed",
            timestamp="2026-11-30T10:00:00Z",
            thinking_steps=["Checking host Bearer super-secret-tok-123\nCompleted rf_lookup_ioc."],
        )
        saved = store.attach_ai_response(ev, inv_res, chat_id="default", analyst_id="alice")
        assert len(saved.thinking_steps) == 1
        assert "super-secret-tok-123" not in saved.thinking_steps[0]
        assert "Completed rf_lookup_ioc." in saved.thinking_steps[0]

        reloaded_store = EventAIStore(storage=storage)
        reloaded = reloaded_store.get_panels(ev.event_key, chat_id="default")
        assert len(reloaded) == 1
        assert reloaded[0].thinking_steps == saved.thinking_steps
    finally:
        storage.dispose()


