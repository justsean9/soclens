"""Composed SOCLearningManager orchestrating retrieval, ingestion, and governance."""

from __future__ import annotations

import threading
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from soclens.agent.audit import AuditLogStore
from soclens.agent.guards import (
    PromptAndSecretGuard,
)
from soclens.agent.policy import (
    AIPolicyStore,
)
from soclens.core_config.config import get_workspace_dir
from soclens.knowledge import (
    SplunkEnvironmentScanner,
)

if TYPE_CHECKING:
    from soclens.storage_repos import StorageManager


from soclens.agent.learning.ingestion_takeaways_mixin import LearningIngestionTakeawaysMixin
from soclens.agent.learning.models import SOCLearningEntry
from soclens.agent.learning.passive_discoverer import PassiveEnvironmentDiscoverer


class SOCLearningManager(LearningIngestionTakeawaysMixin):
    def __init__(
        self,
        storage: StorageManager | Callable[[], Any | None] | None = None,
        *,
        workspace_dir: Path | str | None = None,
        policy_store: AIPolicyStore | None = None,
        audit_store: AuditLogStore | None = None,
    ) -> None:
        self._storage_ref = storage
        self._workspace_dir = (
            Path(workspace_dir).expanduser() if workspace_dir is not None else get_workspace_dir()
        )
        self._policy_store = policy_store
        self._audit_store = audit_store
        self._fallback_storage: StorageManager | None = None
        self._fallback_policy_store: AIPolicyStore | None = None
        self._fallback_audit_store: AuditLogStore | None = None
        self._guard = PromptAndSecretGuard()
        self._discoverer = PassiveEnvironmentDiscoverer()
        self._env_scanner = SplunkEnvironmentScanner(self)
        self._lock = threading.RLock()
        self._frozen_entries: list[SOCLearningEntry] | None = None

