"""SOCLens read-only AI agent subsystem (`audit`, `guards`, `policy`, `tools`, `learning`, `orchestrator`)."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from . import audit, guards, learning, orchestrator, policy, tools
    from .audit import AuditEntry, AuditEventType, AuditLogStore, redact_sensitive_data
    from .guards import PromptAndSecretGuard, frame_untrusted_tool_output, scan_candidate
    from .learning import PassiveEnvironmentDiscoverer, SOCLearningManager
    from .orchestrator import ChatTurnResult, InvestigationResult, SocAgentOrchestrator
    from .policy import AIPolicyConfig, AIPolicyStore, evaluate_tool_permission
    from .tools import (
        ReadOnlyToolRegistry,
        ReadOnlyToolSpec,
        build_default_readonly_registry,
        validate_readonly_spl,
    )

_LAZY_SUBMODULES = frozenset({"audit", "guards", "learning", "orchestrator", "policy", "tools"})
_LAZY_ATTRS: dict[str, str] = {
    "AuditEntry": "audit",
    "AuditEventType": "audit",
    "AuditLogStore": "audit",
    "redact_sensitive_data": "audit",
    "PromptAndSecretGuard": "guards",
    "frame_untrusted_tool_output": "guards",
    "scan_candidate": "guards",
    "PassiveEnvironmentDiscoverer": "learning",
    "SOCLearningManager": "learning",
    "ChatTurnResult": "orchestrator",
    "InvestigationResult": "orchestrator",
    "SocAgentOrchestrator": "orchestrator",
    "AIPolicyConfig": "policy",
    "AIPolicyStore": "policy",
    "evaluate_tool_permission": "policy",
    "ReadOnlyToolRegistry": "tools",
    "ReadOnlyToolSpec": "tools",
    "build_default_readonly_registry": "tools",
    "validate_readonly_spl": "tools",
}

__all__ = [
    "AIPolicyConfig",
    "AIPolicyStore",
    "AuditEntry",
    "AuditEventType",
    "AuditLogStore",
    "ChatTurnResult",
    "InvestigationResult",
    "PassiveEnvironmentDiscoverer",
    "PromptAndSecretGuard",
    "ReadOnlyToolRegistry",
    "ReadOnlyToolSpec",
    "SOCLearningManager",
    "SocAgentOrchestrator",
    "audit",
    "build_default_readonly_registry",
    "evaluate_tool_permission",
    "frame_untrusted_tool_output",
    "guards",
    "learning",
    "orchestrator",
    "policy",
    "redact_sensitive_data",
    "scan_candidate",
    "tools",
    "validate_readonly_spl",
]


def __getattr__(name: str) -> Any:
    if name in _LAZY_SUBMODULES:
        return importlib.import_module(f".{name}", __name__)
    sub = _LAZY_ATTRS.get(name)
    if sub is not None:
        mod = importlib.import_module(f".{sub}", __name__)
        return getattr(mod, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
