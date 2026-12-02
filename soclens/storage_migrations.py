"""Backwards-compatible facade for versioned schema migrations and Postgres sync.

Canonical implementation lives in ``soclens.storage_repos.migrations``.
"""

from __future__ import annotations

from sqlalchemy import inspect

from soclens.storage_repos.migrations import (
    MIGRATIONS,
    MULTIUSER_INDEX_STATEMENTS,
    POSTGRES_GIN_INDEX_STATEMENTS,
    POSTGRES_SYNC_CHANNEL,
    SCHEMA_VERSION,
    PostgresSyncListener,
    SchemaMigration,
    _migration_v1_baseline,
    emit_postgres_sync_notify,
    ensure_composite_pks_and_indexes,
    list_applied_migrations,
    run_schema_migrations,
)

__all__ = [
    "MIGRATIONS",
    "MULTIUSER_INDEX_STATEMENTS",
    "POSTGRES_GIN_INDEX_STATEMENTS",
    "POSTGRES_SYNC_CHANNEL",
    "PostgresSyncListener",
    "SCHEMA_VERSION",
    "SchemaMigration",
    "_migration_v1_baseline",
    "emit_postgres_sync_notify",
    "ensure_composite_pks_and_indexes",
    "inspect",
    "list_applied_migrations",
    "run_schema_migrations",
]
