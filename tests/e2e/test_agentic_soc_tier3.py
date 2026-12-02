"""Tier 3 E2E pairwise cross-feature combination tests for soclens-agentic-soc."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

import tests.e2e.agentic_mocks as _mocks

# Re-export shared E2E fixtures for pytest discovery.
v21_workspace = _mocks.v21_workspace
agentic_workspace = _mocks.agentic_workspace
mock_rf_server = _mocks.mock_rf_server
mock_splunk_es_server = _mocks.mock_splunk_es_server
mock_s1_server = _mocks.mock_s1_server
mock_agentic_llm_server = _mocks.mock_agentic_llm_server
mock_osint_server = _mocks.mock_osint_server

pytestmark = [pytest.mark.e2e, pytest.mark.tier3]

def _find_tool(registry: Any, category: str, *keywords: str) -> Any:
    candidates = [t for t in registry.list_tools() if t.source_category == category]
    assert candidates, f"Expected registered tool in {category!r}"
    for kw in keywords:
        low = kw.lower()
        for tool in candidates:
            if low in tool.name.lower() or low in tool.description.lower():
                return tool
    return candidates[0]

# ==============================================================================
# 2. F5 x F7 x F9: Right-Click ask_only + Button full_investigation + Restart
# ==============================================================================

# ==============================================================================
# 3. F5 x F6: Local Native tool_calls vs Copilot <tool_call> Protocol Parity
# ==============================================================================

# ==============================================================================
# 4. F7 x F8 x F3: Background Triage OFF -> ON -> Re-Poll Deduplication
# ==============================================================================

# ==============================================================================
# 5. F2 x F5 x F4: SPL Injection Attempt During Investigation -> Blocked & Audited
# ==============================================================================

# ==============================================================================
# 6. F4 x F10: Persistent Multi-Type Audit Entries Reload & Filter After Restart
# ==============================================================================

# ==============================================================================
# 7. F7 x F9: All 4 Event Streams Distinct Keys & Per-Pane Panel Rendering
# ==============================================================================

# ==============================================================================
# 8. F3 x F5: ask_only vs cross_search_enabled=False Both Run 0 External Searches
# ==============================================================================

# ==============================================================================
# 9. F5 x F8: Background Triage Runs on Copilot While User Switches Tabs
# ==============================================================================

# ==============================================================================
# 10. F2 x F6 x F7: Cross-Search From ES Notable -> RF v2 + S1 Read-Only
# ==============================================================================

# ==============================================================================
# 11. F2 x F4: Live Tool Categories & Audit Types Match Runtime
# ==============================================================================

@pytest.mark.feature("F2")
@pytest.mark.feature("F4")
def test_tier3_f2_f4_live_categories_and_audit_types(
    agentic_workspace: Path,
) -> None:
    from soclens.agent.audit import VALID_AUDIT_EVENT_TYPES, AuditEntry, AuditLogStore
    from soclens.agent.policy import SOURCE_CATEGORY_TOGGLE_MAP
    from soclens.agent.tools import build_default_readonly_registry

    registry = build_default_readonly_registry()
    live_categories = {t.source_category for t in registry.list_tools()}
    assert live_categories == set(SOURCE_CATEGORY_TOGGLE_MAP)

    store = AuditLogStore()
    for etype in ("prompt", "tool_call", "permission_check", "tool_result", "decision", "blocked_action"):
        assert etype in VALID_AUDIT_EVENT_TYPES
        store.append(
            AuditEntry(
                entry_id=f"doc-{etype}",
                timestamp="2026-11-25T20:50:00Z",
                run_id="r-doc",
                event_key="rf_alert::doc",
                provider="ollama",
                mode="full_investigation",
                event_type=etype,  # type: ignore[arg-type]
            )
        )
    assert len(store.query(run_id="r-doc")) == 6

# ==============================================================================
# 12. F8 x F7: Persisted Seen Watermark Across App Restart Avoids Re-Triage
# ==============================================================================

