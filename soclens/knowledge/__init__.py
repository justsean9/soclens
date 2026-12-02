"""AI-first SOC knowledge distillation, tenant hygiene, and environment scanner subpackage."""

from __future__ import annotations

from soclens.knowledge.scanner_splunk import SplunkEnvironmentScanner
from soclens.knowledge.synthesis import (
    _build_human_title as _build_human_title,
)
from soclens.knowledge.synthesis import (
    _call_llm_json as _call_llm_json,
)
from soclens.knowledge.synthesis import (
    _classify_asset_role as _classify_asset_role,
)
from soclens.knowledge.synthesis import (
    _classify_identity_role as _classify_identity_role,
)
from soclens.knowledge.synthesis import (
    _extract_llm_json_object as _extract_llm_json_object,
)
from soclens.knowledge.synthesis import (
    _infer_category_from_text as _infer_category_from_text,
)
from soclens.knowledge.synthesis import (
    _infer_entities_and_domain_tags as _infer_entities_and_domain_tags,
)
from soclens.knowledge.synthesis import (
    _normalize_category as _normalize_category,
)
from soclens.knowledge.synthesis import (
    _strip_markdown_to_sentences as _strip_markdown_to_sentences,
)
from soclens.knowledge.synthesis import (
    draft_lesson_with_ai,
)
from soclens.knowledge.synthesis import (
    synthesize_chat_turn_lesson as synthesize_chat_turn_lesson,
)
from soclens.knowledge.synthesis import (
    synthesize_takeaway_lesson as synthesize_takeaway_lesson,
)
from soclens.knowledge.tenant_hygiene import (
    _format_schedule_window as _format_schedule_window,
)
from soclens.knowledge.tenant_hygiene import (
    _match_known_tenant_id as _match_known_tenant_id,
)
from soclens.knowledge.tenant_hygiene import (
    detect_unmapped_fields,
    extract_tenant_info,
    infer_concrete_index_from_spl,
    is_concrete_splunk_index,
    resolve_tenant_binding,
    sanitize_knowledge_tags,
    strip_speculative_recommendations,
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
