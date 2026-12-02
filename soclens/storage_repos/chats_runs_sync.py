"""StorageManager domain repository mixin: ChatsRunsSyncMixin."""

from __future__ import annotations

from soclens.storage_repos.cluster_sync_leases_repo import ClusterSyncLeasesRepoMixin


class ChatsRunsSyncMixin(ClusterSyncLeasesRepoMixin):
    """Composed repository mixin for free-form chats, AI runs, and cluster sync leases."""
