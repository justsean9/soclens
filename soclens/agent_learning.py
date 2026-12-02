"""Backwards-compatible facade for `soclens.agent.learning`."""

from __future__ import annotations

from .agent.learning import (
    _MD_HEADING_RE,
    _QUERY_TOKEN_RE,
    VALID_LEARNING_CATEGORIES,
    VALID_LEARNING_SOURCES,
    VALID_LEARNING_STATUSES,
    PassiveEnvironmentDiscoverer,
    SOCLearningEntry,
    SOCLearningManager,
    _clamp_confidence,
    _compute_fingerprint,
    _flatten_strings,
    _normalize_category,
    scan_candidate,
)

__all__ = [
    'VALID_LEARNING_CATEGORIES',
    'VALID_LEARNING_SOURCES',
    'VALID_LEARNING_STATUSES',
    '_QUERY_TOKEN_RE',
    '_MD_HEADING_RE',
    'SOCLearningEntry',
    '_compute_fingerprint',
    '_normalize_category',
    '_clamp_confidence',
    '_flatten_strings',
    'PassiveEnvironmentDiscoverer',
    'SOCLearningManager',
    'scan_candidate',
]
