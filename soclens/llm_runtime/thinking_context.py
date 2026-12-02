"""Reasoning/<think> stream splitter and Copilot SOC context formatting & JSON compaction."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any

from soclens.core_config.config import PivotPayload

from .errors_templates import (
    _THINK_TAG_BLOCK_RE,
    _THINK_TAG_UNCLOSED_RE,
    SOC_PROMPT_TEMPLATES,
    LocalLLMConfigError,
)

_REASONING_KEYS_OPENAI: tuple[str, ...] = (
    "reasoning_content",
    "reasoning",
    "thinking",
    "thought",
    "thinking_content",
    "reasoning_details",
    "reasoning_text",
)
_REASONING_KEYS_OLLAMA: tuple[str, ...] = (
    "thinking",
    "reasoning_content",
    "reasoning",
    "thought",
    "thinking_content",
    "reasoning_details",
    "reasoning_text",
)


def _extract_reasoning_text_value(val: Any, *, is_delta: bool = False) -> str:
    """Extract text from string, list, or mapping reasoning fields (e.g. ``reasoning_details``)."""
    if val is None:
        return ""
    if isinstance(val, str):
        return val
    if isinstance(val, list):
        parts: list[str] = []
        for item in val:
            extracted = _extract_reasoning_text_value(item, is_delta=is_delta)
            if extracted:
                parts.append(extracted)
        if not parts:
            return ""
        return "".join(parts) if is_delta else "\n".join(parts)
    if isinstance(val, Mapping):
        item_type = str(val.get("type") or "").strip().lower()
        if "encrypted" in item_type and not any(
            val.get(k) for k in ("thinking", "reasoning_content", "reasoning", "thought", "text", "summary")
        ):
            return ""
        for k in ("thinking", "reasoning_content", "reasoning", "thought", "text", "summary", "content"):
            sub = val.get(k)
            if sub is None:
                continue
            extracted = _extract_reasoning_text_value(sub, is_delta=is_delta)
            if extracted:
                return extracted
        return ""
    return ""


def _extract_first_reasoning(
    mapping: Mapping[str, Any],
    keys: tuple[str, ...],
    *,
    is_delta: bool = False,
) -> str:
    """Return the first non-empty extracted reasoning text across candidate payload keys."""
    for key in keys:
        extracted = _extract_reasoning_text_value(mapping.get(key), is_delta=is_delta)
        if extracted:
            return extracted
    return ""


def _split_openai_content_parts(
    raw_content: Any,
    *,
    is_delta: bool = False,
) -> tuple[str, str]:
    """Split OpenAI string or structured-part ``content`` into ``(visible_text, reasoning_text)``."""
    if raw_content is None:
        return "", ""
    if isinstance(raw_content, str):
        return raw_content, ""
    if isinstance(raw_content, list):
        vis_parts: list[str] = []
        think_parts: list[str] = []
        for item in raw_content:
            if isinstance(item, str):
                vis_parts.append(item)
                continue
            if not isinstance(item, Mapping):
                continue
            itype = str(item.get("type") or "").strip().lower()
            is_think_part = itype in {
                "thinking",
                "reasoning",
                "thought",
                "reasoning_content",
                "reasoning_text",
                "reasoning.text",
                "reasoning.summary",
                "redacted_thinking",
            } or (
                not itype
                and any(k in item for k in ("thinking", "reasoning", "reasoning_content", "thought"))
                and "text" not in item
            )
            if is_think_part:
                t_val = _extract_reasoning_text_value(item, is_delta=is_delta)
                if t_val:
                    think_parts.append(t_val)
                continue
            txt_raw = item.get("text")
            if txt_raw is None:
                txt_raw = item.get("content")
            if isinstance(txt_raw, Mapping) and "value" in txt_raw:
                txt_raw = txt_raw.get("value")
            if isinstance(txt_raw, str) and txt_raw:
                vis_parts.append(txt_raw)
        sep = "" if is_delta else "\n"
        return "".join(vis_parts), sep.join(think_parts)
    return str(raw_content), ""


def _extract_think_tags(text: str) -> tuple[str, str]:
    """Split ``<think>`` / ``<thinking>`` / ``<thought>`` sections from ``text`` into ``(visible, thinking)``."""
    if not text:
        return text, ""
    low_text = text.lower()
    if "<think" not in low_text and "<thought" not in low_text:
        return text, ""
    thoughts: list[str] = []

    def _collect(match: re.Match[str]) -> str:
        inner = match.group(0)
        tag = str(match.group(1) or "think").lower()
        start_gt = inner.find(">")
        end_lt = inner.lower().rfind(f"</{tag}")
        if start_gt != -1 and end_lt > start_gt:
            body = inner[start_gt + 1 : end_lt].strip()
            if body:
                thoughts.append(body)
        return ""

    visible = _THINK_TAG_BLOCK_RE.sub(_collect, text)
    vis_low = visible.lower()
    if "<think" in vis_low or "<thought" in vis_low:
        m_unclosed = _THINK_TAG_UNCLOSED_RE.search(visible)
        if m_unclosed is not None:
            raw_tail = m_unclosed.group(0)
            gt_idx = raw_tail.find(">")
            if gt_idx != -1:
                body = raw_tail[gt_idx + 1 :].strip()
                if body:
                    thoughts.append(body)
            visible = visible[: m_unclosed.start()]

    if thoughts:
        visible = visible.lstrip("\r\n")
    return visible, "\n".join(thoughts)


class _ThinkTagStreamSplitter:
    """Streaming state machine separating ``<think>``/``<thinking>``/``<thought>`` without splitting normal chunks."""

    _OPEN_TAG_RE = re.compile(r"^<(think(?:ing)?|thought)(?:\s+[^>]*)?>", re.IGNORECASE)
    _OPEN_PREFIXES = ("<think", "<thinking", "<thought")
    _CLOSE_RE_MAP = {
        tag: re.compile(rf"^</{tag}\s*>", re.IGNORECASE)
        for tag in ("think", "thinking", "thought")
    }
    _CLOSE_EXACT_MAP = {
        tag: f"</{tag}>"
        for tag in ("think", "thinking", "thought")
    }

    def __init__(self) -> None:
        self._in_think = False
        self._active_tag = "think"
        self._buf = ""

    def feed(self, chunk: str) -> tuple[str, str]:
        if not chunk:
            return "", ""
        if not self._in_think and not self._buf and "<" not in chunk:
            return chunk, ""

        vis_parts: list[str] = []
        think_parts: list[str] = []
        data = self._buf + chunk
        self._buf = ""

        i = 0
        n = len(data)
        while i < n:
            lt_idx = data.find("<", i)
            if lt_idx == -1:
                seg = data[i:]
                if self._in_think:
                    think_parts.append(seg)
                else:
                    vis_parts.append(seg)
                break

            if lt_idx > i:
                seg = data[i:lt_idx]
                if self._in_think:
                    think_parts.append(seg)
                else:
                    vis_parts.append(seg)

            rem = data[lt_idx:]
            rem_low = rem.lower()
            if self._in_think:
                close_re = self._CLOSE_RE_MAP[self._active_tag]
                m_close = close_re.match(rem)
                if m_close is not None:
                    self._in_think = False
                    i = lt_idx + m_close.end()
                    continue

                target_close = self._CLOSE_EXACT_MAP[self._active_tag]
                target_prefix = f"</{self._active_tag}"
                if (
                    ">" not in rem
                    and len(rem) < len(target_close) + 12
                    and (target_prefix.startswith(rem_low) or rem_low.startswith(target_prefix))
                ):
                    self._buf = rem
                    break

                think_parts.append("<")
                i = lt_idx + 1
                continue

            m_open = self._OPEN_TAG_RE.match(rem)
            if m_open is not None:
                self._in_think = True
                self._active_tag = str(m_open.group(1) or "think").lower()
                i = lt_idx + m_open.end()
                continue

            if ">" not in rem and len(rem) < 64:
                could_open = any(p.startswith(rem_low) for p in self._OPEN_PREFIXES) or any(
                    rem_low.startswith(p) and (len(rem_low) == len(p) or rem_low[len(p)].isspace())
                    for p in self._OPEN_PREFIXES
                )
                if could_open:
                    self._buf = rem
                    break

            vis_parts.append("<")
            i = lt_idx + 1

        return "".join(vis_parts), "".join(think_parts)

    def flush(self) -> tuple[str, str]:
        if not self._buf:
            return "", ""
        rem = self._buf
        self._buf = ""
        if self._in_think:
            return "", rem
        return rem, ""


def format_llm_copilot_context(context: str | PivotPayload | Mapping[str, Any]) -> str:
    """Format bundled ``[ES + Tenant + S1 + RF]`` SOC context into prompt text."""
    if isinstance(context, str):
        rendered = context.strip()
        if not rendered:
            raise LocalLLMConfigError("Copilot context cannot be empty.")
        return rendered

    if isinstance(context, PivotPayload):
        title_parts = ["SOC Triage Pivot"]
        if context.tenant_id:
            title_parts.append(f"Tenant {context.tenant_id}")
        if context.hostname:
            title_parts.append(context.hostname)
        elif context.entity:
            title_parts.append(context.entity)
        title = " | ".join(title_parts)

        sections: list[str] = [f"# {title}"]
        if context.summary and context.summary.strip():
            sections.append(f"## Summary\n{context.summary.strip()}")

        scope_lines: list[str] = []
        for label, val in (
            ("Source Tab", context.source_tab),
            ("Tenant ID", context.tenant_id),
            ("Tier", context.tier),
            ("Site Name", context.site_name),
            ("Site ID", context.site_id),
            ("Earliest", context.earliest),
            ("Latest", context.latest),
        ):
            if val:
                scope_lines.append(f"- **{label}**: {val}")
        if scope_lines:
            sections.append("## Tenant & Scope\n" + "\n".join(scope_lines))

        ioc_lines: list[str] = []
        for label, val in (
            ("Entity", context.entity),
            ("Entity Type", context.entity_type),
            ("Hostname", context.hostname),
            ("Username", context.username),
            ("Source IP", context.src_ip),
            ("Destination IP", context.dest_ip),
            ("SHA-1", context.sha1),
            ("SHA-256", context.sha256),
            ("Original SID", context.orig_sid),
        ):
            if val:
                ioc_lines.append(f"- **{label}**: `{val}`")
        if ioc_lines:
            sections.append("## Indicators & Entities\n" + "\n".join(ioc_lines))

        if context.spl_query and context.spl_query.strip():
            sections.append(f"## Splunk Query\n```spl\n{context.spl_query.strip()}\n```")

        for heading, blob in (
            ("Splunk ES Finding", context.es_finding),
            ("SentinelOne Threat / Context", context.s1_threat),
            ("Recorded Future Enrichment", context.rf_enrichment),
        ):
            if blob:
                rendered_blob = json.dumps(blob, indent=2, ensure_ascii=False, default=str)
                sections.append(f"## {heading}\n```json\n{rendered_blob}\n```")

        has_substance = any(
            (
                context.summary and context.summary.strip(),
                context.tenant_id,
                context.tier,
                context.site_name,
                context.site_id,
                context.entity,
                context.hostname,
                context.username,
                context.src_ip,
                context.dest_ip,
                context.sha1,
                context.sha256,
                context.orig_sid,
                context.spl_query and context.spl_query.strip(),
                context.es_finding,
                context.s1_threat,
                context.rf_enrichment,
            )
        )
        if not has_substance:
            raise LocalLLMConfigError("Copilot context cannot be empty.")
        return "\n\n".join(sections)

    if isinstance(context, Mapping):
        if not context:
            raise LocalLLMConfigError("Copilot context cannot be empty.")
        return json.dumps(dict(context), indent=2, ensure_ascii=False, default=str)

    raise LocalLLMConfigError("Unsupported copilot context type.")


_NOISY_TELEMETRY_KEYS: frozenset[str] = frozenset({
    "_bkt",
    "_cd",
    "_indextime",
    "_serial",
    "_si",
    "_subsecond",
    "_sourcetype",
    "punct",
})
_UNTRUSTED_CTX_BLOCK_RE = re.compile(
    r"(<untrusted_event_context>)(.*?)(</untrusted_event_context>)",
    re.DOTALL,
)
_JSON_FENCE_BLOCK_RE = re.compile(
    r"```json\s*\n([\[{].*?[\]}])\s*\n```",
    re.DOTALL | re.IGNORECASE,
)


def _flatten_json_for_copilot(
    obj: Any,
    *,
    prefix: str = "",
    out: list[str] | None = None,
    depth: int = 0,
    max_lines: int = 160,
) -> list[str]:
    """Flatten nested telemetry JSON into compact ``key.path: value`` lines."""
    lines = out if out is not None else []
    if len(lines) >= max_lines:
        return lines
    if depth > 5:
        rendered = json.dumps(obj, ensure_ascii=False, default=str)
        if len(rendered) > 300:
            rendered = rendered[:297] + "..."
        lines.append(f"{prefix}: {rendered}" if prefix else rendered)
        return lines
    if isinstance(obj, Mapping):
        for raw_k, val in obj.items():
            if len(lines) >= max_lines:
                break
            k = str(raw_k).strip()
            if not k or k in _NOISY_TELEMETRY_KEYS:
                continue
            if val in (None, "", [], {}):
                continue
            path = f"{prefix}.{k}" if prefix else k
            if isinstance(val, (Mapping, list)):
                _flatten_json_for_copilot(
                    val, prefix=path, out=lines, depth=depth + 1, max_lines=max_lines
                )
            else:
                sval = str(val).strip().replace("\r\n", " ").replace("\n", " ")
                if len(sval) > 420:
                    sval = sval[:417] + "..."
                lines.append(f"{path}: {sval}")
        return lines
    if isinstance(obj, list):
        scalars = [x for x in obj if not isinstance(x, (Mapping, list)) and x not in (None, "")]
        if scalars and len(scalars) == len(obj):
            joined = ", ".join(str(x).strip() for x in scalars[:12])
            if len(scalars) > 12:
                joined += f" (+{len(scalars) - 12} more)"
            lines.append(f"{prefix}: {joined}" if prefix else joined)
            return lines
        for idx, item in enumerate(obj[:10]):
            if len(lines) >= max_lines:
                break
            idx_path = f"{prefix}[{idx}]" if prefix else f"[{idx}]"
            _flatten_json_for_copilot(
                item, prefix=idx_path, out=lines, depth=depth + 1, max_lines=max_lines
            )
        if len(obj) > 10 and len(lines) < max_lines:
            lines.append(f"{prefix}: (+{len(obj) - 10} additional items omitted)")
        return lines
    sval = str(obj).strip()
    if sval:
        lines.append(f"{prefix}: {sval}" if prefix else sval)
    return lines


def compact_copilot_context_text(text: str, *, max_untrusted_chars: int = 8000) -> str:
    """Compact oversized JSON blocks in Copilot turns so Agent Sandbox does not write parser scripts."""
    if not text or len(text) <= 900:
        return text

    def _compact_json_fence(match: re.Match[str]) -> str:
        raw_json = match.group(1).strip()
        if len(raw_json) <= 800:
            return match.group(0)
        try:
            parsed = json.loads(raw_json)
        except ValueError:
            return match.group(0)
        flat = _flatten_json_for_copilot(parsed)
        if not flat:
            return match.group(0)
        return "\n".join(f"- {ln}" for ln in flat)

    def _compact_untrusted_block(match: re.Match[str]) -> str:
        open_tag, inner, close_tag = match.group(1), match.group(2), match.group(3)
        body = inner.strip()
        if len(body) <= 800:
            return match.group(0)
        compacted = body
        if body.startswith(("{", "[")):
            try:
                parsed = json.loads(body)
            except ValueError:
                parsed = None
            if parsed is not None:
                flat = _flatten_json_for_copilot(parsed)
                if flat:
                    compacted = "\n".join(flat)
        else:
            compacted = _JSON_FENCE_BLOCK_RE.sub(_compact_json_fence, body)
        if len(compacted) > max_untrusted_chars:
            compacted = compacted[:max_untrusted_chars].rstrip() + "\n...[context compacted for Copilot]..."
        return f"{open_tag}\n{compacted}\n{close_tag}"

    result = _UNTRUSTED_CTX_BLOCK_RE.sub(_compact_untrusted_block, text)
    result = _JSON_FENCE_BLOCK_RE.sub(_compact_json_fence, result)
    return result


def build_copilot_prompt(
    template_key: str,
    context: str | PivotPayload | Mapping[str, Any],
    *,
    extra_instruction: str = "",
) -> tuple[str, str]:
    """Validate ``template_key`` and build ``(system_prompt, user_content)``."""
    key = template_key.strip().lower()
    template = SOC_PROMPT_TEMPLATES.get(key)
    if template is None:
        available = ", ".join(SOC_PROMPT_TEMPLATES.keys())
        raise LocalLLMConfigError(
            f"Unknown SOC prompt template '{template_key}'. Available: {available}"
        )

    rendered_context = format_llm_copilot_context(context)
    prefix = template.get("user_prefix", "")
    parts = [f"{prefix}{rendered_context}"]
    extra = extra_instruction.strip()
    if extra:
        parts.append(f"\n\nAdditional analyst instructions:\n{extra}")
    user_content = "".join(parts).strip()
    return template["system_prompt"], user_content
