"""Hermes-inspired SOC self-learning, base-knowledge seeding, and passive discovery."""

from __future__ import annotations

from soclens.agent.guards import (
    LearningGuardResult,
    PromptAndSecretGuard,
    scan_candidate,
)
from soclens.agent.learning.manager import SOCLearningManager
from soclens.agent.learning.models import (
    _MD_HEADING_RE as _MD_HEADING_RE,
)
from soclens.agent.learning.models import (
    _QUERY_TOKEN_RE as _QUERY_TOKEN_RE,
)
from soclens.agent.learning.models import (
    VALID_LEARNING_CATEGORIES,
    VALID_LEARNING_SOURCES,
    VALID_LEARNING_STATUSES,
    SOCLearningEntry,
)
from soclens.agent.learning.models import (
    _clamp_confidence as _clamp_confidence,
)
from soclens.agent.learning.models import (
    _compute_fingerprint as _compute_fingerprint,
)
from soclens.agent.learning.models import (
    _flatten_strings as _flatten_strings,
)
from soclens.agent.learning.models import (
    _normalize_category as _normalize_category,
)
from soclens.agent.learning.passive_discoverer import PassiveEnvironmentDiscoverer

__all__ = [
    "LearningGuardResult",
    "PassiveEnvironmentDiscoverer",
    "PromptAndSecretGuard",
    "SOCLearningEntry",
    "SOCLearningManager",
    "VALID_LEARNING_CATEGORIES",
    "VALID_LEARNING_SOURCES",
    "VALID_LEARNING_STATUSES",
    "scan_candidate",
]
