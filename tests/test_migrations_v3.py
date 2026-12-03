"""Tests for SOCLens v3 schema migrations, FTS5/GIN/vector readiness, and NativeHybridMemoryProvider."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import create_engine, inspect, text

from soclens.agent.learning.providers import (
    MemoryEpisode,
    MemoryProviderProtocol,
    NativeHybridMemoryProvider,
)
from soclens.llm_runtime.token_budget import count_tokens
from soclens.storage_repos import DatabaseConfig, StorageManager
from soclens.storage_repos.migrations import (
    POSTGRES_GIN_INDEX_STATEMENTS,
    SCHEMA_VERSION,
    list_applied_migrations,
    run_schema_migrations,
)
from soclens.storage_repos.tables import METADATA, schema_migrations_table


def test_fresh_sqlite_schema_v3_tables_columns_and_fts(tmp_path: Path) -> None:
    assert SCHEMA_VERSION == 3
    db_path = tmp_path / "fresh_v3.db"
    stor = StorageManager(DatabaseConfig(backend="sqlite", sqlite_path=db_path))
    try:
        stor._ensure_ready()
        with stor._engine.connect() as conn:
            insp = inspect(conn)
            for tbl in (
                "soc_personas",
                "soc_entities",
                "soc_entity_edges",
                "query_telemetry",
            ):
                assert insp.has_table(tbl), f"Missing v3 table {tbl}"

            for tbl in (
                "freeform_threads",
                "queue_item_chats",
                "event_ai_panels",
                "ai_runs",
            ):
                cols = {str(c["name"]) for c in insp.get_columns(tbl)}
                assert "persona_id" in cols, f"Missing persona_id on {tbl}"

            learn_cols = {str(c["name"]) for c in insp.get_columns("soc_learnings")}
            assert {"metadata_json", "locked"}.issubset(learn_cols)

            fts_row = conn.execute(
                text(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='soc_entities_fts'"
                )
            ).first()
            assert fts_row is not None

            applied = list_applied_migrations(conn, schema_migrations_table)
            assert [m["version"] for m in applied] == [1, 2, 3]
    finally:
        stor.dispose()


def test_upgrade_v2_database_to_v3_preserves_existing_rows_idempotently(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_v2.db"
    engine = create_engine(f"sqlite:///{db_path}")
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "CREATE TABLE schema_migrations ("
                    "version INTEGER PRIMARY KEY, name VARCHAR(128) NOT NULL, applied_at FLOAT NOT NULL)"
                )
            )
            conn.execute(
                text(
                    "CREATE TABLE freeform_threads ("
                    "id VARCHAR(128) PRIMARY KEY, profile_name VARCHAR(128) NOT NULL DEFAULT 'default', "
                    "owner_id VARCHAR(128) NOT NULL DEFAULT '', owner_workstation VARCHAR(128) NOT NULL DEFAULT '', "
                    "is_shared BOOLEAN NOT NULL DEFAULT 0, shared_at VARCHAR(64) NOT NULL DEFAULT '', "
                    "shared_with_json TEXT NOT NULL DEFAULT '[]', title TEXT NOT NULL DEFAULT 'New Hunt', "
                    "pinned BOOLEAN NOT NULL DEFAULT 0, provider VARCHAR(64) NOT NULL DEFAULT '', "
                    "model VARCHAR(128) NOT NULL DEFAULT '', created_at VARCHAR(64) NOT NULL DEFAULT '', "
                    "updated_at VARCHAR(64) NOT NULL DEFAULT '')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO freeform_threads (id, title) VALUES ('t-legacy-1', 'Legacy Hunt')"
                )
            )
            conn.execute(
                text(
                    "CREATE TABLE soc_learnings ("
                    "id VARCHAR(128) PRIMARY KEY, fingerprint VARCHAR(256) NOT NULL, "
                    "category VARCHAR(64) NOT NULL DEFAULT 'environment_fact', title TEXT NOT NULL DEFAULT '', "
                    "content TEXT NOT NULL DEFAULT '', source VARCHAR(64) NOT NULL DEFAULT 'manual_learn', "
                    "status VARCHAR(32) NOT NULL DEFAULT 'active', confidence FLOAT NOT NULL DEFAULT 1.0, "
                    "seen_count INTEGER NOT NULL DEFAULT 1, use_count INTEGER NOT NULL DEFAULT 0, "
                    "pinned BOOLEAN NOT NULL DEFAULT 0, tags_json TEXT NOT NULL DEFAULT '[]', "
                    "tags_text TEXT NOT NULL DEFAULT '', tenant_id VARCHAR(256) NOT NULL DEFAULT '', "
                    "tenant_field VARCHAR(128) NOT NULL DEFAULT '', tenant_scope VARCHAR(32) NOT NULL DEFAULT 'unmapped', "
                    "created_by VARCHAR(128) NOT NULL DEFAULT '', created_at FLOAT NOT NULL DEFAULT 0.0, "
                    "updated_at FLOAT NOT NULL DEFAULT 0.0)"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO soc_learnings (id, fingerprint, title, content) "
                    "VALUES ('l-legacy-1', 'fp-1', 'Scanner', 'Authorized Nessus scanner at 10.20.4.15')"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES "
                    "(1, 'initial_schema_v1', 1.0), (2, 'postgres_pk_gin_and_kdf_v2', 2.0)"
                )
            )
    finally:
        engine.dispose()

    stor = StorageManager(DatabaseConfig(backend="sqlite", sqlite_path=db_path))
    try:
        stor._ensure_ready()
        with stor._engine.begin() as conn:
            # Re-run migrations idempotently
            newly = run_schema_migrations(conn, "sqlite", schema_migrations_table)
            assert newly == []
            row = conn.execute(
                text("SELECT id, title, persona_id FROM freeform_threads WHERE id = 't-legacy-1'")
            ).mappings().first()
            assert row is not None
            assert row["title"] == "Legacy Hunt"
            assert row["persona_id"] == ""

            lrow = conn.execute(
                text("SELECT id, metadata_json, locked FROM soc_learnings WHERE id = 'l-legacy-1'")
            ).mappings().first()
            assert lrow is not None
            assert lrow["metadata_json"] == "{}"
            assert bool(lrow["locked"]) is False
    finally:
        stor.dispose()


def test_postgres_gin_statements_and_metadata_tables_defined() -> None:
    assert any("idx_soc_entities_fts_gin" in stmt for stmt in POSTGRES_GIN_INDEX_STATEMENTS)
    for tbl_name in ("soc_personas", "soc_entities", "soc_entity_edges", "query_telemetry"):
        assert tbl_name in METADATA.tables


def test_native_hybrid_memory_provider_four_tiers_and_token_caps(tmp_path: Path) -> None:
    stor = StorageManager(DatabaseConfig(backend="sqlite", sqlite_path=tmp_path / "mem.db"))
    try:
        stor._ensure_ready()
        provider = NativeHybridMemoryProvider(stor)
        assert isinstance(provider, MemoryProviderProtocol)

        health = provider.health_check()
        assert health.ok is True
        assert health.provider == "native_hybrid"

        # Retain sanitized episodes across tenants (including secret redaction)
        res1 = provider.retain_episode(
            MemoryEpisode(
                tenant_id="acme",
                tenant_field="tenant",
                category="takeaway",
                title="Acme Scanner Baseline",
                content="Authorized scanner 10.20.4.15 runs Tuesday 02:00Z with Authorization: Bearer sk-secret-1234567890123456.",
                tags=["scanner", "acme"],
                status="active",
                metadata={"target_scope": "index=sim_net"},
            )
        )
        assert res1["ok"] is True
        assert "sk-secret-1234567890123456" not in res1["entry"]["content"]

        provider.retain_episode(
            MemoryEpisode(
                tenant_id="beta",
                tenant_field="tenant",
                category="standing_model",
                title="Beta Standing Playbook",
                content="Beta tenant VPN egress originates from 198.51.100.44.",
                status="active",
            )
        )

        # Tenant isolation + Copilot 350-token cap vs Local 2500-token cap
        recall_copilot = provider.recall_context(
            "scanner 10.20.4.15",
            tenant_id="acme",
            is_copilot=True,
        )
        assert recall_copilot.max_tokens == 350
        assert recall_copilot.tokens_used <= 350
        assert "Beta Standing Playbook" not in recall_copilot.context_markdown
        assert count_tokens(recall_copilot.context_markdown) <= 350

        recall_local = provider.recall_context(
            "scanner",
            tenant_id="acme",
            is_copilot=False,
        )
        assert recall_local.max_tokens == 2500
        assert "Acme Scanner Baseline" in recall_local.context_markdown

        models_beta = provider.reflect_models(tenant_id="beta")
        assert len(models_beta) == 1
        assert models_beta[0].title == "Beta Standing Playbook"

        # Kill switch / isolated bypass
        blocked = provider.recall_context("scanner", kill_switch_active=True)
        assert blocked.items == []
        assert blocked.context_markdown == ""
    finally:
        stor.dispose()
