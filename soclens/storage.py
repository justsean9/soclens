"""Unified multi-dialect SQLAlchemy 2.0 storage backend for SOCLens.

Supports local embedded SQLite (WAL mode + FTS5 + JSON1) by default, as well as
optional shared external PostgreSQL (``pg8000``), MySQL/MariaDB (``PyMySQL``),
and custom SQLAlchemy DSNs with TLS/SSL and connection pooling.

Security invariant: ``settings.json``, API keys, DB passwords, and Vault
references are NEVER persisted in any database table. All alert payloads,
Event AI panels, audit entries, and SOC learnings pass ``redact_sensitive_data``
before persistence.
"""

from __future__ import annotations

from typing import Any

from soclens.storage_migrations import SCHEMA_VERSION
from soclens.storage_repos.chats_runs_sync import ChatsRunsSyncMixin
from soclens.storage_repos.engine_base import (
    DatabaseConfig,
    _attach_idle_pre_ping,
    _sanitize_db_error,
    test_db_connection,
)
from soclens.storage_repos.tables import (
    DEFAULT_RETENTION_DAYS,
    DEFAULT_UI_BRANDING,
    METADATA,
    SUPPORTED_DB_BACKENDS,
    admin_controlled_settings_table,
    ai_policies_table,
    ai_runs_table,
    alert_snapshots_table,
    alerts_history_table,
    audit_logs_table,
    chat_live_states_table,
    discovered_tenants_table,
    event_ai_panels_table,
    freeform_messages_table,
    freeform_threads_table,
    ioc_sightings_table,
    normalize_ui_branding,
    queue_item_chats_table,
    rf_user_mappings_table,
    s1_site_mappings_table,
    schema_migrations_table,
    soc_learning_revisions_table,
    soc_learnings_table,
    sync_leases_table,
    ui_branding_table,
    unique_events_table,
    user_credentials_table,
    user_profiles_table,
    validate_ui_branding_input,
    workspace_layouts_table,
)

_PyList = list


class StorageManager(ChatsRunsSyncMixin):
    """Unified multi-dialect persistence manager composed from modular domain repositories."""


class SOCLearningStore:
    """Global storage-backed repository wrapper for SOC learnings and revisions."""

    def __init__(self, storage: StorageManager) -> None:
        self._storage = storage

    @property
    def storage(self) -> StorageManager:
        return self._storage

    def upsert(self, **kwargs: Any) -> dict[str, Any]:
        return self._storage.upsert_learning(**kwargs)

    def get(self, learning_id: str) -> dict[str, Any] | None:
        return self._storage.get_learning(learning_id)

    def get_by_fingerprint(self, fingerprint: str) -> dict[str, Any] | None:
        return self._storage.get_learning_by_fingerprint(fingerprint)

    def list(
        self,
        *,
        status: str | None = None,
        category: str | None = None,
        source: str | None = None,
        limit: int = 200,
    ) -> _PyList[dict[str, Any]]:
        return self._storage.list_learnings(
            status=status,
            category=category,
            source=source,
            limit=limit,
        )

    def search(
        self,
        query: str,
        *,
        status: str | None = "active",
        category: str | None = None,
        limit: int = 10,
    ) -> _PyList[dict[str, Any]]:
        return self._storage.search_learnings(
            query,
            status=status,
            category=category,
            limit=limit,
        )

    def delete(self, learning_id: str) -> bool:
        return self._storage.delete_learning(learning_id)

    def increment_use(self, learning_id: str, delta: int = 1) -> bool:
        return self._storage.increment_learning_use(learning_id, delta=delta)

    def record_revision(self, **kwargs: Any) -> dict[str, Any]:
        return self._storage.record_learning_revision(**kwargs)

    def get_revisions(self, learning_id: str) -> _PyList[dict[str, Any]]:
        return self._storage.get_learning_revisions(learning_id)


__all__ = [
    "DEFAULT_RETENTION_DAYS",
    "DEFAULT_UI_BRANDING",
    "DatabaseConfig",
    "METADATA",
    "SCHEMA_VERSION",
    "SOCLearningStore",
    "SUPPORTED_DB_BACKENDS",
    "StorageManager",
    "_attach_idle_pre_ping",
    "_sanitize_db_error",
    "admin_controlled_settings_table",
    "ai_policies_table",
    "ai_runs_table",
    "alert_snapshots_table",
    "alerts_history_table",
    "audit_logs_table",
    "chat_live_states_table",
    "discovered_tenants_table",
    "event_ai_panels_table",
    "freeform_messages_table",
    "freeform_threads_table",
    "ioc_sightings_table",
    "normalize_ui_branding",
    "queue_item_chats_table",
    "rf_user_mappings_table",
    "s1_site_mappings_table",
    "schema_migrations_table",
    "soc_learning_revisions_table",
    "soc_learnings_table",
    "sync_leases_table",
    "test_db_connection",
    "ui_branding_table",
    "unique_events_table",
    "user_credentials_table",
    "user_profiles_table",
    "validate_ui_branding_input",
    "workspace_layouts_table",
]
