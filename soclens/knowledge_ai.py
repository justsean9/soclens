"""Backwards-compatible facade for AI-first SOC knowledge distillation and environment discovery.

Canonical implementation lives in ``soclens.knowledge``.
"""

from __future__ import annotations

from soclens.knowledge import (
    SplunkEnvironmentScanner,
    detect_unmapped_fields,
    draft_lesson_with_ai,
    extract_tenant_info,
    infer_concrete_index_from_spl,
    is_concrete_splunk_index,
    resolve_tenant_binding,
    sanitize_knowledge_tags,
    strip_speculative_recommendations,
    synthesize_chat_turn_lesson,
)
from soclens.knowledge import (
    _build_human_title as _build_human_title,
)
from soclens.knowledge import (
    _call_llm_json as _call_llm_json,
)
from soclens.knowledge import (
    _classify_asset_role as _classify_asset_role,
)
from soclens.knowledge import (
    _classify_identity_role as _classify_identity_role,
)
from soclens.knowledge import (
    _extract_llm_json_object as _extract_llm_json_object,
)
from soclens.knowledge import (
    _format_schedule_window as _format_schedule_window,
)
from soclens.knowledge import (
    _infer_category_from_text as _infer_category_from_text,
)
from soclens.knowledge import (
    _infer_entities_and_domain_tags as _infer_entities_and_domain_tags,
)
from soclens.knowledge import (
    _match_known_tenant_id as _match_known_tenant_id,
)
from soclens.knowledge import (
    _normalize_category as _normalize_category,
)
from soclens.knowledge import (
    _strip_markdown_to_sentences as _strip_markdown_to_sentences,
)
from soclens.knowledge import (
    synthesize_takeaway_lesson as synthesize_takeaway_lesson,
)

__all__ = [
    "SplunkEnvironmentScanner",
    "detect_unmapped_fields",
    "draft_lesson_with_ai",
    "extract_tenant_info",
    "infer_concrete_index_from_spl",
    "is_concrete_splunk_index",
    "resolve_tenant_binding",
    "sanitize_knowledge_tags",
    "strip_speculative_recommendations",
    "synthesize_chat_turn_lesson",
]
