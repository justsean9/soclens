"""Unified multi-dialect SQLAlchemy 2.0 storage manager and SOC learning store."""

from __future__ import annotations

from typing import Any

from soclens.storage_repos.chats_runs_sync import ChatsRunsSyncMixin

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
