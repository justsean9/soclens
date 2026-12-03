"""Observation masking (N=3 full turns) and Direct Line Conversation Folding (>7,000 tokens)."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from soclens.llm_runtime.token_budget import count_tokens

_TOOL_NAME_ATTR_RE = re.compile(r'name="([^"]+)"')
_CALL_ID_HINT_RE = re.compile(r"call_id=['\"]([^'\"]+)['\"]")


def _mask_tool_body(content: str, *, tool_name: str = "", call_id: str = "") -> str:
    cid = call_id
    if not cid:
        m_cid = _CALL_ID_HINT_RE.search(content)
        if m_cid:
            cid = m_cid.group(1)
    tname = tool_name
    if not tname:
        m_t = _TOOL_NAME_ATTR_RE.search(content)
        if m_t:
            tname = m_t.group(1)
    first_line = ""
    for ln in str(content or "").splitlines():
        s = ln.strip()
        if s and not s.startswith("<tool_result"):
            first_line = s[:140]
            break
    cid_part = f" call_id={cid!r}" if cid else ""
    t_part = tname or "tool"
    return (
        f"[Masked earlier {t_part} result ({len(content)} chars{cid_part}): {first_line} "
        f"— re-expand via local_expand_tool_result if needed]"
    )


def apply_observation_masking(
    messages: Sequence[Mapping[str, Any]],
    *,
    keep_recent_tool_turns: int = 3,
    is_copilot: bool = False,
) -> list[dict[str, Any]]:
    """Keep the most recent N tool-result messages in full and mask older tool outputs."""
    out = [dict(m) for m in messages]
    keep_n = max(1, int(keep_recent_tool_turns))
    tool_indices: list[int] = []
    for idx, msg in enumerate(out):
        role = str(msg.get("role") or "").strip().lower()
        content = str(msg.get("content") or "")
        if role == "tool" or (is_copilot and "<tool_result" in content):
            tool_indices.append(idx)

    if len(tool_indices) <= keep_n:
        return out

    to_mask = set(tool_indices[:-keep_n])
    for idx in to_mask:
        msg = out[idx]
        content = str(msg.get("content") or "")
        if content.startswith("[Masked earlier "):
            continue
        call_id = str(msg.get("tool_call_id") or "").strip()
        tool_name = str(msg.get("name") or "").strip()
        out[idx]["content"] = _mask_tool_body(content, tool_name=tool_name, call_id=call_id)
    return out


class DirectLineFolder:
    """Tracks cumulative Direct Line tokens and triggers clean conversation rollover above threshold."""

    def __init__(self, *, fold_threshold_tokens: int = 7000) -> None:
        self.fold_threshold_tokens = max(1000, int(fold_threshold_tokens))
        self.cumulative_tokens: int = 0
        self.fold_count: int = 0

    def estimate_messages_tokens(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        system_prompt: str | None = None,
    ) -> int:
        total = count_tokens(system_prompt or "")
        for m in messages:
            total += count_tokens(str(m.get("content") or "")) + 4
        return total

    def record_turn_tokens(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        system_prompt: str | None = None,
        response_text: str = "",
    ) -> int:
        sent = self.estimate_messages_tokens(messages, system_prompt=system_prompt)
        recv = count_tokens(response_text)
        self.cumulative_tokens += sent + recv
        return self.cumulative_tokens

    def should_fold(self) -> bool:
        return self.cumulative_tokens >= self.fold_threshold_tokens

    def build_folded_state(
        self,
        *,
        question: str,
        persona_name: str = "",
        observations: Sequence[str] = (),
        executed_tool_calls: Sequence[Mapping[str, Any]] = (),
        collected_iocs: Sequence[str] = (),
    ) -> str:
        self.fold_count += 1
        self.cumulative_tokens = 0
        lines = [
            f"[Folded Investigation State #{self.fold_count}]",
            f"Original Request: {str(question or '').strip()[:500]}",
        ]
        if persona_name:
            lines.append(f"Active Persona: {persona_name}")
        if collected_iocs:
            lines.append("Key IOCs: " + ", ".join(str(x) for x in list(collected_iocs)[:20]))
        if executed_tool_calls:
            call_lines = []
            for tc in list(executed_tool_calls)[-10:]:
                tname = str(tc.get("tool_name") or "")
                ok = "ok" if tc.get("ok") else "error"
                summ = str(tc.get("summary") or tc.get("error") or "")[:140]
                call_lines.append(f"- {tname} ({ok}): {summ}")
            lines.append("Executed Tool Calls:\n" + "\n".join(call_lines))
        if observations:
            lines.append("Key Observations:\n" + "\n".join(str(o)[:160] for o in list(observations)[-8:]))
        lines.append("Continue investigation from this folded state without repeating completed searches.")
        return "\n\n".join(lines)
