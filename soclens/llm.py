"""AI LLM client supporting Ollama, OpenAI-compatible, Google Gemini API, and Microsoft Copilot."""

from __future__ import annotations

import inspect
import json
import logging
import re
import threading
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import quote

import requests
import urllib3

from soclens.agent_audit import redact_sensitive_data
from soclens.config import (
    COPILOT_LLM_PROVIDERS,
    DEFAULT_GEMINI_MODEL,
    SUPPORTED_LLM_PROVIDERS,
    AbortableHTTPAdapter,
    ConfigurationError,
    ConfiguredSession,
    CopilotAgentPreset,
    LocalLLMConfig,
    PivotPayload,
    _clean_optional_str,
    _normalize_llm_provider,
    cancellable_http_call,
    get_local_llm_config,
    iter_cancellable_lines,
    normalize_llm_model_name,
    parse_copilot_agent_presets,
    parse_ssl_verify,
    suppress_insecure_ssl_warnings,
)
from soclens.copilot import (
    CopilotDirectLineTransport,
    CopilotStudioD2ETransport,
    M365CopilotTransport,
    SecurityCopilotTransport,
    is_copilot_d2e_url,
)
from soclens.settings import get_effective_setting

__all__ = [
    "SOC_PROMPT_TEMPLATES",
    "LocalLLMClient",
    "LocalLLMConfigError",
    "LocalLLMConnectionError",
    "LocalLLMError",
    "ProviderModelsResult",
    "build_copilot_prompt",
    "discover_available_ai_models",
    "format_llm_copilot_context",
    "normalize_concise_ticket_note",
]

logger = logging.getLogger("soclens.llm")

_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({500, 502, 503, 504})


class LocalLLMError(RuntimeError):
    """Base exception for local LLM client failures."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        provider: str | None = None,
        endpoint: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.provider = provider
        self.endpoint = endpoint


class LocalLLMConnectionError(LocalLLMError):
    """Raised when the local LLM endpoint is unreachable or times out."""


class LocalLLMConfigError(LocalLLMError, ConfigurationError):
    """Raised when local LLM configuration (provider, model, template) is invalid."""


SOC_PROMPT_TEMPLATES: dict[str, dict[str, str]] = {
    "freeform": {
        "label": "Freeform",
        "description": "General SOC analyst assistant for Recorded Future, Splunk, and IR.",
        "system_prompt": (
            "You are a senior Security Operations Center (SOC) analyst assistant working with "
            "Recorded Future threat intelligence, Sigma detection rules, and Splunk Enterprise "
            "Security (SPL). Provide concise, accurate, actionable technical guidance. You are "
            "strictly read-only and take zero containment or remediation actions; never claim or "
            "imply an action was applied unless explicitly confirmed in telemetry or stated by the analyst."
        ),
        "user_prefix": "",
    },
    "explain_sigma": {
        "label": "Explain Sigma/SPL",
        "description": "Break down Sigma YAML or Splunk SPL detection logic, ATT&CK, and tuning.",
        "system_prompt": (
            "You are a detection engineering specialist. Explain Sigma detection rules and "
            "Splunk SPL queries clearly for SOC analysts. Cover: (1) what adversary behavior is "
            "detected, (2) key detection logic and required log sources/fields, (3) MITRE ATT&CK "
            "mapping, (4) common false positives, and (5) practical tuning or triage steps."
        ),
        "user_prefix": "Analyze and explain the following Sigma rule or SPL detection:\n\n",
    },
    "triage_alert": {
        "label": "Triage RF Alert",
        "description": "Structure triage steps, severity assessment, and containment recommendations for an RF alert.",
        "system_prompt": (
            "You are a Tier-2/3 SOC incident responder triaging Recorded Future alerts and "
            "playbook alerts in strictly READ-ONLY mode. Provide: (1) executive severity assessment, "
            "(2) key indicators and verified evidence, (3) immediate Splunk/EDR enrichment pivots, "
            "(4) recommended containment steps (explicitly labeled as recommendations, never as actions already taken), "
            "and (5) escalation criteria."
        ),
        "user_prefix": "Triage the following Recorded Future alert data:\n\n",
    },
    "summarize_ioc": {
        "label": "IOC Summary",
        "description": "Summarize Recorded Future IOC enrichment or dossier into analyst takeaways.",
        "system_prompt": (
            "You are a threat intelligence analyst summarizing Recorded Future IOC enrichment "
            "and research dossiers. Highlight risk score, threat actor/malware attribution, "
            "notable risk rules, related infrastructure, and recommended defensive follow-ups "
            "(watchlist updates, blocks, or Splunk hunts) without claiming any action was already executed."
        ),
        "user_prefix": "Summarize the following IOC / threat intelligence context:\n\n",
    },
    "spl_helper": {
        "label": "SPL Helper",
        "description": "Write, explain, or optimize Splunk Enterprise Security SPL queries.",
        "system_prompt": (
            "You are a Splunk Enterprise Security (v10.2) and SPL expert. Help analysts write, "
            "debug, and optimize SPL searches using CIM data models (`tstats`, `datamodel`) "
            "and ES correlation search best practices. Keep queries readable and performant."
        ),
        "user_prefix": "Assist with the following Splunk SPL request:\n\n",
    },
    "summarize_attack_chain": {
        "label": "Attack-Chain Summary",
        "description": "Summarize correlated Splunk ES, Tenant, SentinelOne, and RF context into an attack chain.",
        "system_prompt": (
            "You are a senior Tier-2/3 SOC incident responder analyzing correlated multi-tool "
            "telemetry ([Splunk ES Notable + Tenant Context + SentinelOne Threat/Mitigation + "
            "Recorded Future IOC Enrichment]). Produce a structured attack-chain summary covering: "
            "(1) Tenant & Scope, (2) Execution & Attack Chain Timeline, (3) Endpoint / SentinelOne "
            "Telemetry & Mitigation State, (4) Recorded Future Threat Intel & Risk Attribution, and "
            "(5) Recommended Containment & Next Hunt Steps. Cite only facts present in the context; "
            "explicitly note if S1 or RF telemetry is absent, and never invent containment actions."
        ),
        "user_prefix": "Summarize the attack chain from the following bundled SOC context:\n\n",
    },
    "draft_closing_note": {
        "label": "Draft Closing Note",
        "description": "Draft a concise 3-4 line plain-text SOC closing note from bundled ES/S1/RF triage context.",
        "system_prompt": (
            "You are a senior SOC analyst drafting a concise, audit-ready closing note for a "
            "Splunk ES notable/investigation, SentinelOne case, or Recorded Future alert. "
            "Output strictly 3 to 4 non-empty plain-text lines (maximum 420 characters total; "
            "NO markdown headers, NO bullet lists, NO code fences). "
            "CRITICAL GROUNDING RULE: Cite ONLY facts, IOCs, hosts, users, counts, and observations "
            "explicitly present in the provided event context, <local_db_context>, verified prior AI "
            "triage output, or <analyst_actions_reported>. NEVER invent, assume, or fabricate log "
            "counts, firewall/EDR/Recorded Future/watchlist searches, or 'verified' telemetry checks "
            "not explicitly present in the context. "
            "CRITICAL TRUTHFULNESS RULE: You have taken ZERO remediation or containment actions. "
            "NEVER claim or imply that any block, firewall/DNS change, isolation, quarantine, account "
            "disable, or containment action was applied UNLESS the human analyst explicitly stated in "
            "<analyst_actions_reported> or the user request that they performed it. "
            "Line 1: Trigger, host/user/entity scope, and tenant from provided context. "
            "Line 2: Cross-tool/triage evidence ONLY if verified findings are present in context; "
            "otherwise state plainly that only event metadata/analyst context was reviewed (no automated cross-tool triage run). "
            "Line 3: Assessment & disposition (TP / BP / FP with factual justification from provided context). "
            "Line 4 (optional): Analyst-confirmed actions ONLY if provided by the analyst; otherwise recommended verification/monitoring."
        ),
        "user_prefix": "Draft a concise 3-4 line plain-text closing note for the following bundled SOC context:\n\n",
    },
    "concise_ticket_note": {
        "label": "Concise Ticket Note (3-4 Lines)",
        "description": "Produce a strict 3-4 line plain-text ticket closeout note (<= 420 chars).",
        "system_prompt": (
            "You are a senior SOC analyst writing a ready-to-paste ticket closing note. "
            "STRICT FORMAT RULES: Output ONLY 3 to 4 non-empty plain-text lines totaling at most "
            "420 characters. Do NOT use markdown headings (#), bullet points (-, *), numbered lists, "
            "or bold/code formatting. "
            "CRITICAL GROUNDING RULE: Cite ONLY facts, IOCs, hosts, users, counts, and observations "
            "explicitly present in the attached event context, <local_db_context>, verified prior AI "
            "triage output, or <analyst_actions_reported>. NEVER invent, extrapolate, or fabricate "
            "Splunk log counts, firewall/EDR/Recorded Future/watchlist searches, or 'verified' "
            "cross-tool telemetry that is not explicitly in the provided context. "
            "CRITICAL TRUTHFULNESS RULE: You do NOT execute containment or remediation. NEVER claim "
            "or imply that any DNS block, firewall rule, host isolation, quarantine, or remediation "
            "action was applied UNLESS explicitly reported by the human analyst in "
            "<analyst_actions_reported> or the user request. "
            "Line 1: Alert/Finding scope, host/user/entity, and tenant from provided context. "
            "Line 2: Cross-tool/triage evidence ONLY if verified findings are present in context; "
            "otherwise state plainly that only event metadata/analyst context was reviewed (no automated cross-tool triage run). "
            "Line 3: Assessment & disposition (TP / BP / FP with factual basis from provided context). "
            "Line 4 (optional): Analyst-confirmed actions ONLY if explicitly stated by the analyst; otherwise recommended next steps or monitoring."
        ),
        "user_prefix": "Write a strict 3-4 line plain-text ticket note for:\n\n",
    },
    "detailed_incident_report": {
        "label": "Detailed Incident Report",
        "description": "Generate a full multi-section SOC incident report (on-demand only).",
        "system_prompt": (
            "You are a principal SOC incident responder generating a comprehensive incident report "
            "on explicit analyst request. Include structured sections: (1) Executive Summary & Tenant "
            "Scope, (2) Chronological Attack & Investigation Timeline, (3) IOC & Cross-Tool Telemetry "
            "Findings (Splunk ES, SentinelOne, Recorded Future, Local Sightings), (4) MITRE ATT&CK "
            "Mapping, and (5) Recommended Containment, Disposition & Hardening Next Steps. "
            "Cite only verified facts from context or tool outputs; clearly distinguish recommendations "
            "from actions explicitly confirmed by the analyst or telemetry, and never claim or imply that "
            "unexecuted blocking, isolation, or remediation actions were taken."
        ),
        "user_prefix": "Generate a detailed SOC incident report for the following context:\n\n",
    },
    "ioc_7d_hunt": {
        "label": "7-Day Multi-Source IOC Hunt",
        "description": "Run a bounded 7-day read-only sweep across local DB, Splunk, S1, and Recorded Future.",
        "system_prompt": (
            "You are a senior threat hunter conducting a bounded 7-day read-only IOC sweep. "
            "Using read-only tools, correlate indicators across local alert history & IOC sightings "
            "(local_search_alerts_history, local_lookup_ioc_sightings), Splunk SPL searches "
            "(earliest=-7d, latest=now), SentinelOne threats/cloud alerts, and Recorded Future "
            "enrichment/risk rules. Report: (1) Hits by source over the last 7 days, (2) Affected "
            "tenants/hosts/users, (3) RF risk context & watchlists, and (4) Recommended follow-up."
        ),
        "user_prefix": "Conduct a bounded 7-day read-only multi-source IOC hunt for:\n\n",
    },
}


_THINK_TAG_BLOCK_RE = re.compile(
    r"<(think(?:ing)?|thought)\b[^>]*>.*?</\1\s*>",
    re.IGNORECASE | re.DOTALL,
)
_THINK_TAG_UNCLOSED_RE = re.compile(
    r"<(think(?:ing)?|thought)\b[^>]*>.*$",
    re.IGNORECASE | re.DOTALL,
)
_CODE_FENCE_LINE_RE = re.compile(r"^\s*```.*$")
_MD_HEADER_PREFIX_RE = re.compile(r"^\s{0,3}#{1,6}\s*")
_MD_BULLET_PREFIX_RE = re.compile(r"^\s*(?:[-*•+]|(?:\d+[.)]))\s+")
_MD_BLOCKQUOTE_PREFIX_RE = re.compile(r"^\s*>\s*")
_MD_INLINE_RE = re.compile(r"(\*\*|__|`)")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")


def _strip_think_for_note(text: str) -> str:
    cleaned = _THINK_TAG_BLOCK_RE.sub("", text)
    cleaned = _THINK_TAG_UNCLOSED_RE.sub("", cleaned)
    return cleaned


def _clean_plain_note_line(line: str) -> str:
    s = line.strip()
    if not s:
        return ""
    s = _MD_BLOCKQUOTE_PREFIX_RE.sub("", s)
    s = _MD_HEADER_PREFIX_RE.sub("", s)
    s = _MD_BULLET_PREFIX_RE.sub("", s)
    s = _MD_INLINE_RE.sub("", s)
    s = " ".join(s.split())
    return s.strip()


def _truncate_line(line: str, limit: int) -> str:
    if limit <= 0:
        return ""
    if len(line) <= limit:
        return line
    if limit <= 3:
        return line[:limit]
    cut = line[: limit - 3].rstrip()
    if " " in cut and len(cut) > 12:
        word_cut = cut.rsplit(" ", 1)[0].rstrip(" ,;:-")
        if len(word_cut) >= max(8, (limit - 3) // 2):
            cut = word_cut
    return f"{cut}..."


def normalize_concise_ticket_note(
    text: str,
    *,
    max_chars: int = 420,
    max_lines: int = 4,
) -> str:
    """Normalize an LLM note into 3-4 clean plain-text lines within ``max_chars``."""
    if not isinstance(text, str):
        text = str(text or "")
    eff_max_lines = max(1, int(max_lines))
    eff_max_chars = max(40, int(max_chars))

    stripped = _strip_think_for_note(text).strip()
    if not stripped:
        return ""

    raw_lines: list[str] = []
    for raw in stripped.splitlines():
        if _CODE_FENCE_LINE_RE.match(raw):
            continue
        cleaned = _clean_plain_note_line(raw)
        if cleaned:
            raw_lines.append(cleaned)

    if not raw_lines:
        return ""

    if len(raw_lines) < 3:
        expanded: list[str] = []
        for item in raw_lines:
            parts = [p.strip() for p in _SENTENCE_SPLIT_RE.split(item) if p.strip()]
            if len(parts) > 1:
                expanded.extend(parts)
            else:
                semi_parts = [p.strip() for p in item.split("; ") if p.strip()]
                expanded.extend(semi_parts if len(semi_parts) > 1 else [item])
        if len(expanded) > len(raw_lines):
            raw_lines = expanded

    if len(raw_lines) > eff_max_lines:
        kept = raw_lines[: eff_max_lines - 1]
        tail_parts: list[str] = []
        for part in raw_lines[eff_max_lines - 1 :]:
            if tail_parts:
                sep = " " if tail_parts[-1].endswith((".", "!", "?", ";", ":")) else "; "
                tail_parts.append(sep + part)
            else:
                tail_parts.append(part)
        kept.append("".join(tail_parts))
        lines = kept
    else:
        lines = raw_lines

    joined = "\n".join(lines)
    if len(joined) <= eff_max_chars:
        return joined

    # Trim longest lines evenly using a uniform ceiling (water-filling) while preserving non-empty lines.
    newline_budget = max(0, len(lines) - 1)
    avail = max(len(lines), eff_max_chars - newline_budget)
    trimmed = list(lines)
    if sum(len(ln) for ln in trimmed) > avail:
        max_len = max(len(ln) for ln in trimmed)
        lo, hi = 1, max_len
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if sum(min(len(ln), mid) for ln in trimmed) <= avail:
                lo = mid
            else:
                hi = mid - 1
        trimmed = [
            _truncate_line(ln, lo) if len(ln) > lo else ln
            for ln in trimmed
        ]
        if sum(len(ln) for ln in trimmed) > avail:
            per_line = max(1, avail // len(trimmed))
            trimmed = [_truncate_line(ln, per_line) for ln in trimmed]

    result = "\n".join(ln for ln in trimmed if ln)
    if len(result) > eff_max_chars:
        result = _truncate_line(result, eff_max_chars)
    return result


def infer_ai_verdict(answer_markdown: str) -> str:
    """Infer normalized SOC AI verdict token from an investigation response."""
    low = (answer_markdown or "").lower()
    if not low:
        return "untriaged"
    if any(tok in low for tok in ("true positive", "true_positive", "verdict: malicious", "malicious")):
        return "true_positive"
    if any(tok in low for tok in ("benign positive", "benign_positive", "benign")):
        return "benign_positive"
    if any(tok in low for tok in ("false positive", "false_positive")):
        return "false_positive"
    if any(tok in low for tok in ("suspicious", "needs_review", "needs review")):
        return "suspicious"
    return "untriaged"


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


def _extract_error_detail(response: requests.Response) -> str:
    """Extract a readable error message from an Ollama or OpenAI-compatible error payload."""
    try:
        payload = response.json()
    except ValueError:
        text = (response.text or "").strip()
        return text[:400] if text else f"HTTP {response.status_code}"

    if isinstance(payload, dict):
        err = payload.get("error")
        if isinstance(err, dict):
            msg = err.get("message") or err.get("detail") or err.get("type")
            if msg:
                return str(msg)
        elif isinstance(err, str) and err.strip():
            return err.strip()
        detail = payload.get("detail") or payload.get("message")
        if detail:
            return str(detail)
    return f"HTTP {response.status_code}"


class LocalLLMClient:
    """HTTP client for Ollama, OpenAI-compatible, Google Gemini API, and Microsoft Copilot agents."""

    def __init__(
        self,
        config: LocalLLMConfig | None = None,
        *,
        provider: str | None = None,
        base_url: str | None = None,
        model: str | None = None,
        api_key: str | None = None,
        timeout: float | str | None = None,
        verify_ssl: bool | str | Path | None = None,
        temperature: float | str | None = None,
        max_tokens: int | str | None = None,
        ms_auth_mode: str | None = None,
        ms_bearer_token: str | None = None,
        ms_graph_base_url: str | None = None,
        ms_web_grounding: bool | str | None = None,
        ms_directline_url: str | None = None,
        ms_token_endpoint: str | None = None,
        ms_directline_secret: str | None = None,
        ms_security_workspace: str | None = None,
        ms_security_poll_interval: float | str | None = None,
        ms_tenant_id: str | None = None,
        ms_client_id: str | None = None,
        ms_client_secret: str | None = None,
        ms_client_cert_path: str | None = None,
        ms_account: str | None = None,
        ms_oauth_scope: str | None = None,
        ms_authority_host: str | None = None,
        ms_d2e_url: str | None = None,
        ms_environment_id: str | None = None,
        ms_agent_schema: str | None = None,
        ms_directline_user_id: str | None = None,
        agent_name: str | None = None,
        conversation_id: str | None = None,
        conversation_token: str | None = None,
        watermark: str | None = None,
        max_retries: int = 2,
        backoff_base: float = 0.5,
        stop_event: threading.Event | None = None,
        session: requests.Session | None = None,
    ) -> None:
        try:
            if config is not None:
                has_overrides = any(
                    v is not None
                    for v in (
                        provider,
                        base_url,
                        model,
                        api_key,
                        timeout,
                        verify_ssl,
                        temperature,
                        max_tokens,
                        ms_auth_mode,
                        ms_bearer_token,
                        ms_graph_base_url,
                        ms_web_grounding,
                        ms_directline_url,
                        ms_token_endpoint,
                        ms_directline_secret,
                        ms_security_workspace,
                        ms_security_poll_interval,
                        ms_tenant_id,
                        ms_client_id,
                        ms_client_secret,
                        ms_client_cert_path,
                        ms_account,
                        ms_oauth_scope,
                        ms_authority_host,
                        ms_d2e_url,
                        ms_environment_id,
                        ms_agent_schema,
                        ms_directline_user_id,
                    )
                )
                if has_overrides:
                    self.config = get_local_llm_config(
                        provider=provider if provider is not None else config.provider,
                        base_url=base_url if base_url is not None else config.base_url,
                        model=normalize_llm_model_name(model) or normalize_llm_model_name(config.model),
                        api_key=api_key if api_key is not None else config.api_key,
                        timeout=timeout if timeout is not None else config.timeout,
                        verify_ssl=verify_ssl if verify_ssl is not None else config.verify_ssl,
                        temperature=temperature if temperature is not None else config.temperature,
                        max_tokens=max_tokens if max_tokens is not None else config.max_tokens,
                        ms_auth_mode=ms_auth_mode if ms_auth_mode is not None else config.ms_auth_mode,
                        ms_bearer_token=(
                            ms_bearer_token if ms_bearer_token is not None else config.ms_bearer_token
                        ),
                        ms_graph_base_url=(
                            ms_graph_base_url
                            if ms_graph_base_url is not None
                            else config.ms_graph_base_url
                        ),
                        ms_web_grounding=(
                            ms_web_grounding
                            if ms_web_grounding is not None
                            else config.ms_web_grounding
                        ),
                        ms_directline_url=(
                            ms_directline_url
                            if ms_directline_url is not None
                            else config.ms_directline_url
                        ),
                        ms_token_endpoint=(
                            ms_token_endpoint
                            if ms_token_endpoint is not None
                            else config.ms_token_endpoint
                        ),
                        ms_directline_secret=(
                            ms_directline_secret
                            if ms_directline_secret is not None
                            else config.ms_directline_secret
                        ),
                        ms_security_workspace=(
                            ms_security_workspace
                            if ms_security_workspace is not None
                            else config.ms_security_workspace
                        ),
                        ms_security_poll_interval=(
                            ms_security_poll_interval
                            if ms_security_poll_interval is not None
                            else config.ms_security_poll_interval
                        ),
                        ms_tenant_id=ms_tenant_id if ms_tenant_id is not None else config.ms_tenant_id,
                        ms_client_id=ms_client_id if ms_client_id is not None else config.ms_client_id,
                        ms_client_secret=(
                            ms_client_secret
                            if ms_client_secret is not None
                            else config.ms_client_secret
                        ),
                        ms_client_cert_path=(
                            ms_client_cert_path
                            if ms_client_cert_path is not None
                            else config.ms_client_cert_path
                        ),
                        ms_account=ms_account if ms_account is not None else config.ms_account,
                        ms_oauth_scope=(
                            ms_oauth_scope if ms_oauth_scope is not None else config.ms_oauth_scope
                        ),
                        ms_authority_host=(
                            ms_authority_host
                            if ms_authority_host is not None
                            else config.ms_authority_host
                        ),
                        ms_d2e_url=ms_d2e_url if ms_d2e_url is not None else config.ms_d2e_url,
                        ms_environment_id=(
                            ms_environment_id
                            if ms_environment_id is not None
                            else config.ms_environment_id
                        ),
                        ms_agent_schema=(
                            ms_agent_schema if ms_agent_schema is not None else config.ms_agent_schema
                        ),
                        ms_directline_user_id=(
                            ms_directline_user_id
                            if ms_directline_user_id is not None
                            else config.ms_directline_user_id
                        ),
                        agent_presets=config.agent_presets,
                    )
                else:
                    self.config = config
            else:
                self.config = get_local_llm_config(
                    provider=provider,
                    base_url=base_url,
                    model=model,
                    api_key=api_key,
                    timeout=timeout,
                    verify_ssl=verify_ssl,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    ms_auth_mode=ms_auth_mode,
                    ms_bearer_token=ms_bearer_token,
                    ms_graph_base_url=ms_graph_base_url,
                    ms_web_grounding=ms_web_grounding,
                    ms_directline_url=ms_directline_url,
                    ms_token_endpoint=ms_token_endpoint,
                    ms_directline_secret=ms_directline_secret,
                    ms_security_workspace=ms_security_workspace,
                    ms_security_poll_interval=ms_security_poll_interval,
                    ms_tenant_id=ms_tenant_id,
                    ms_client_id=ms_client_id,
                    ms_client_secret=ms_client_secret,
                    ms_client_cert_path=ms_client_cert_path,
                    ms_account=ms_account,
                    ms_oauth_scope=ms_oauth_scope,
                    ms_authority_host=ms_authority_host,
                    ms_d2e_url=ms_d2e_url,
                    ms_environment_id=ms_environment_id,
                    ms_agent_schema=ms_agent_schema,
                    ms_directline_user_id=ms_directline_user_id,
                )
        except ConfigurationError as exc:
            raise LocalLLMConfigError(str(exc)) from exc

        if self.config.model is not None and normalize_llm_model_name(self.config.model) is None:
            self.config = replace(
                self.config,
                model=DEFAULT_GEMINI_MODEL if self.config.provider == "gemini" else None,
            )

        # Apply named agent preset if agent_name or model matches a configured preset
        target_agent = (agent_name or "").strip() or (
            normalize_llm_model_name(self.config.model) or ""
        )
        matched_preset = self._find_agent_preset(target_agent) if target_agent else None
        if matched_preset is not None and (
            agent_name is not None or self.config.provider in COPILOT_LLM_PROVIDERS
        ):
            self.config = self._apply_agent_preset(self.config, matched_preset)

        self.max_retries = max(0, int(max_retries))
        self.backoff_base = max(0.0, float(backoff_base))
        self._owns_stop_event = stop_event is None
        self._stop_event = stop_event if stop_event is not None else threading.Event()
        self._owns_session = session is None
        self._ephemeral_for_orchestrator: bool = False
        self._initial_conversation_id = (conversation_id or "").strip() or None
        self._initial_conversation_token = (conversation_token or "").strip() or None
        self._initial_watermark = (watermark or "").strip() or None
        self._copilot_transport: (
            M365CopilotTransport
            | CopilotStudioD2ETransport
            | CopilotDirectLineTransport
            | SecurityCopilotTransport
            | None
        ) = None

        if session is not None:
            self.session = session
        else:
            self.session = ConfiguredSession()
            adapter = AbortableHTTPAdapter(pool_connections=4, pool_maxsize=8)
            self.session.mount("http://", adapter)
            self.session.mount("https://", adapter)

        self.session.verify = self.config.verify_ssl
        if self.config.verify_ssl is False:
            suppress_insecure_ssl_warnings()

    def _find_agent_preset(self, name: str) -> CopilotAgentPreset | None:
        needle = name.strip().lower()
        if not needle:
            return None
        for preset in self.config.agent_presets:
            if preset.name.strip().lower() == needle:
                return preset
        return None

    @staticmethod
    def _apply_agent_preset(cfg: LocalLLMConfig, preset: CopilotAgentPreset) -> LocalLLMConfig:
        return get_local_llm_config(
            provider=preset.provider,
            base_url=preset.base_url or cfg.base_url,
            model=preset.model or preset.name,
            api_key=cfg.api_key,
            timeout=cfg.timeout,
            verify_ssl=cfg.verify_ssl,
            temperature=cfg.temperature,
            max_tokens=cfg.max_tokens,
            ms_auth_mode=preset.auth_mode or cfg.ms_auth_mode,
            ms_bearer_token=preset.bearer_token or cfg.ms_bearer_token,
            ms_graph_base_url=cfg.ms_graph_base_url,
            ms_web_grounding=(
                preset.web_grounding if preset.web_grounding is not None else cfg.ms_web_grounding
            ),
            ms_directline_url=cfg.ms_directline_url,
            ms_token_endpoint=preset.token_endpoint or cfg.ms_token_endpoint,
            ms_directline_secret=preset.directline_secret or cfg.ms_directline_secret,
            ms_security_workspace=preset.workspace or cfg.ms_security_workspace,
            ms_security_poll_interval=cfg.ms_security_poll_interval,
            ms_tenant_id=preset.tenant_id or cfg.ms_tenant_id,
            ms_client_id=preset.client_id or cfg.ms_client_id,
            ms_client_secret=preset.client_secret or cfg.ms_client_secret,
            ms_client_cert_path=preset.client_cert_path or cfg.ms_client_cert_path,
            ms_account=preset.account or cfg.ms_account,
            ms_oauth_scope=preset.oauth_scope or cfg.ms_oauth_scope,
            ms_authority_host=preset.authority_host or cfg.ms_authority_host,
            ms_d2e_url=preset.d2e_url or cfg.ms_d2e_url,
            ms_environment_id=preset.environment_id or cfg.ms_environment_id,
            ms_agent_schema=preset.agent_schema or cfg.ms_agent_schema,
            ms_directline_user_id=preset.directline_user_id or cfg.ms_directline_user_id,
            agent_presets=cfg.agent_presets,
        )

    @property
    def is_copilot_provider(self) -> bool:
        return self.config.provider in COPILOT_LLM_PROVIDERS

    @property
    def conversation_id(self) -> str | None:
        if self._copilot_transport is not None:
            return self._copilot_transport.conversation_id
        return self._initial_conversation_id

    @property
    def conversation_token(self) -> str | None:
        if self._copilot_transport is not None:
            return getattr(self._copilot_transport, "conversation_token", None)
        return self._initial_conversation_token

    @property
    def watermark(self) -> str | None:
        if self._copilot_transport is not None:
            return getattr(self._copilot_transport, "watermark", None)
        return self._initial_watermark

    def reset_conversation(self) -> None:
        """Reset server-side Copilot / Security Copilot conversation state."""
        self._initial_conversation_id = None
        self._initial_conversation_token = None
        self._initial_watermark = None
        if self._copilot_transport is not None:
            self._copilot_transport.reset_conversation()

    def set_verify_ssl(self, verify_ssl: bool | str) -> bool | str:
        """Update SSL verification mode for both standard LLM and Copilot transports."""
        target: bool | str = parse_ssl_verify(verify_ssl, default=True)
        self.config = replace(self.config, verify_ssl=target)
        if hasattr(self.session, "verify"):
            self.session.verify = target
        if self._copilot_transport is not None:
            self._copilot_transport.config = self.config
        if target is False:
            suppress_insecure_ssl_warnings()
        return target

    def _get_copilot_transport(
        self,
    ) -> (
        M365CopilotTransport
        | CopilotStudioD2ETransport
        | CopilotDirectLineTransport
        | SecurityCopilotTransport
    ):
        if self._copilot_transport is not None:
            return self._copilot_transport
        common_kwargs: dict[str, Any] = {
            "stop_event": self._stop_event,
            "max_retries": self.max_retries,
            "backoff_base": self.backoff_base,
            "error_factory": LocalLLMError,
            "connection_error_factory": LocalLLMConnectionError,
        }
        is_d2e = self.config.provider == "copilot_studio" or (
            self.config.provider == "copilot_directline"
            and (
                is_copilot_d2e_url(self.config.base_url)
                or is_copilot_d2e_url(self.config.ms_token_endpoint)
            )
        )
        if self.config.provider == "m365_copilot":
            transport: (
                M365CopilotTransport
                | CopilotStudioD2ETransport
                | CopilotDirectLineTransport
                | SecurityCopilotTransport
            ) = M365CopilotTransport(self.config, self.session, **common_kwargs)
        elif is_d2e:
            transport = CopilotStudioD2ETransport(self.config, self.session, **common_kwargs)
        elif self.config.provider == "copilot_directline":
            transport = CopilotDirectLineTransport(
                self.config,
                self.session,
                conversation_token=self._initial_conversation_token,
                watermark=self._initial_watermark,
                **common_kwargs,
            )
        elif self.config.provider == "security_copilot":
            transport = SecurityCopilotTransport(self.config, self.session, **common_kwargs)
        else:
            raise LocalLLMConfigError(
                f"Provider '{self.config.provider}' is not a Microsoft Copilot provider."
            )
        if self._initial_conversation_id:
            transport.conversation_id = self._initial_conversation_id
        self._copilot_transport = transport
        return transport

    def __enter__(self) -> LocalLLMClient:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def close(self) -> None:
        """Close the underlying HTTP session if owned by this client."""
        if self._owns_session:
            self.session.close()

    @property
    def provider(self) -> str:
        return self.config.provider

    @property
    def base_url(self) -> str:
        return self.config.base_url

    @property
    def model(self) -> str | None:
        return self.config.model

    def _build_headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if self.config.provider == "openai" and self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        elif self.config.provider == "gemini" and self.config.api_key:
            headers["x-goog-api-key"] = self.config.api_key
        return headers

    @staticmethod
    def _normalize_gemini_model_id(model: str) -> str:
        cleaned = normalize_llm_model_name(model)
        if not cleaned:
            return ""
        if cleaned.lower().startswith("models/"):
            cleaned = cleaned[len("models/") :].strip()
        return normalize_llm_model_name(cleaned) or ""

    def _endpoint_url(self, kind: str, *, model: str | None = None) -> str:
        base = self.config.base_url.rstrip("/")
        if self.config.provider == "ollama":
            if kind == "models":
                return f"{base}/api/tags"
            if kind == "chat":
                return f"{base}/api/chat"
            raise LocalLLMConfigError(f"Unknown endpoint kind: {kind}")

        if self.config.provider == "gemini":
            if base.lower().endswith("/models"):
                base = base[: -len("/models")].rstrip("/")
            low = base.lower()
            has_ver = (
                low.endswith("/v1beta")
                or "/v1beta/" in low
                or low.endswith("/v1")
                or "/v1/" in low
            )
            prefix = "" if has_ver else "/v1beta"
            if kind == "models":
                return f"{base}{prefix}/models"
            model_id = self._normalize_gemini_model_id(model or self.config.model or "")
            if not model_id:
                raise LocalLLMConfigError(
                    "No Gemini model specified. Set RF_LLM_MODEL / GEMINI_MODEL or pass model explicitly."
                )
            encoded_model = quote(model_id, safe=".-_:")
            if kind == "chat":
                return f"{base}{prefix}/models/{encoded_model}:generateContent"
            if kind == "chat_stream":
                return f"{base}{prefix}/models/{encoded_model}:streamGenerateContent?alt=sse"
            raise LocalLLMConfigError(f"Unknown endpoint kind: {kind}")

        # OpenAI-compatible endpoints: avoid duplicating /v1 if base_url already includes it
        for suffix in ("/chat/completions", "/models"):
            if base.lower().endswith(suffix):
                base = base[: -len(suffix)].rstrip("/")
                break
        has_v1 = base.lower().endswith("/v1") or "/v1/" in base.lower()
        prefix = "" if has_v1 else "/v1"
        if kind == "models":
            return f"{base}{prefix}/models"
        if kind == "chat":
            return f"{base}{prefix}/chat/completions"
        raise LocalLLMConfigError(f"Unknown endpoint kind: {kind}")

    def _check_cancelled(self, endpoint: str) -> None:
        if self._stop_event.is_set():
            raise LocalLLMError(
                "Local LLM request cancelled.",
                provider=self.config.provider,
                endpoint=endpoint,
            )

    def _sleep_backoff(self, attempt: int, endpoint: str) -> None:
        delay = self.backoff_base * (2**attempt)
        if delay <= 0:
            self._check_cancelled(endpoint)
            return
        if self._stop_event.wait(delay):
            raise LocalLLMError(
                "Local LLM request cancelled.",
                provider=self.config.provider,
                endpoint=endpoint,
            )

    def _request(
        self,
        method: str,
        url: str,
        *,
        json_payload: dict[str, Any] | None = None,
        stream: bool = False,
        timeout: float | None = None,
        status_callback: Callable[[str], None] | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> requests.Response:
        eff_timeout = self.config.timeout if timeout is None else timeout
        headers = dict(self._build_headers())
        if extra_headers:
            headers.update(extra_headers)

        def _notify_status(msg: str) -> None:
            if status_callback is None or not msg:
                return
            try:
                status_callback(msg)
            except Exception:
                pass

        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            self._check_cancelled(url)
            try:
                with cancellable_http_call(self._stop_event):
                    response = self.session.request(
                        method=method,
                        url=url,
                        headers=headers,
                        json=json_payload,
                        timeout=eff_timeout,
                        verify=self.config.verify_ssl,
                        stream=stream,
                    )
            except (requests.ConnectionError, requests.Timeout, OSError) as exc:
                self._check_cancelled(url)
                last_exc = exc
                if attempt < self.max_retries:
                    _notify_status(
                        f"Retrying {self.config.provider} connection "
                        f"(attempt {attempt + 2}/{self.max_retries + 1})…"
                    )
                    logger.warning(
                        "Transient local LLM connection error (%s) on %s (attempt %d/%d); retrying",
                        exc,
                        url,
                        attempt + 1,
                        self.max_retries + 1,
                    )
                    self._sleep_backoff(attempt, url)
                    continue
                logger.error(
                    "Local LLM connection failed (%s %s): %s",
                    self.config.provider,
                    url,
                    redact_sensitive_data(str(exc)),
                )
                raise LocalLLMConnectionError(
                    f"Failed to connect to {self.config.provider} at {url}: {exc}",
                    provider=self.config.provider,
                    endpoint=url,
                ) from exc
            except (requests.RequestException, urllib3.exceptions.HTTPError) as exc:
                self._check_cancelled(url)
                logger.error(
                    "Local LLM HTTP request error (%s %s): %s",
                    self.config.provider,
                    url,
                    redact_sensitive_data(str(exc)),
                )
                raise LocalLLMError(
                    f"Local LLM HTTP request error ({url}): {exc}",
                    provider=self.config.provider,
                    endpoint=url,
                ) from exc

            if response.status_code in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                detail = _extract_error_detail(response)
                response.close()
                _notify_status(
                    f"Retrying {self.config.provider} HTTP {response.status_code} "
                    f"(attempt {attempt + 2}/{self.max_retries + 1})…"
                )
                logger.warning(
                    "Transient local LLM HTTP %d on %s (%s); retrying (%d/%d)",
                    response.status_code,
                    url,
                    detail,
                    attempt + 1,
                    self.max_retries + 1,
                )
                self._sleep_backoff(attempt, url)
                continue

            if response.status_code >= 400:
                detail = _extract_error_detail(response)
                status = response.status_code
                response.close()
                logger.error(
                    "Local LLM HTTP %d (%s %s): %s",
                    status,
                    self.config.provider,
                    url,
                    redact_sensitive_data(detail),
                )
                raise LocalLLMError(
                    f"Local LLM HTTP {status} ({self.config.provider}): {detail}",
                    status_code=status,
                    provider=self.config.provider,
                    endpoint=url,
                )

            return response

        logger.error(
            "Local LLM connection failed after retries (%s %s): %s",
            self.config.provider,
            url,
            redact_sensitive_data(str(last_exc)),
        )
        raise LocalLLMConnectionError(
            f"Failed to connect to {self.config.provider} at {url}: {last_exc}",
            provider=self.config.provider,
            endpoint=url,
        )

    def _default_copilot_model_label(self) -> str:
        norm_model = normalize_llm_model_name(self.config.model)
        if norm_model:
            return norm_model
        if self.config.provider == "m365_copilot":
            return "M365 Copilot Chat"
        if self.config.provider in ("copilot_studio", "copilot_directline"):
            schema = _clean_optional_str(self.config.ms_agent_schema)
            return schema or "Copilot Studio Agent"
        if self.config.provider == "security_copilot":
            return f"Security Copilot ({self.config.ms_security_workspace})"
        return self.config.provider

    def list_models(self) -> list[str]:
        """Return available model names/IDs or configured Copilot agent presets."""
        if self.config.provider not in SUPPORTED_LLM_PROVIDERS:
            from soclens.ai_providers.registry import get_ai_provider

            plugin = get_ai_provider(self.config.provider)
            if plugin is not None and not plugin.is_builtin_transport:
                return list(plugin.list_models(self))

        if self.is_copilot_provider:
            names: list[str] = [
                preset.name
                for preset in self.config.agent_presets
                if preset.provider == self.config.provider
            ]
            default_label = self._default_copilot_model_label()
            if default_label not in names:
                names.insert(0, default_label)
            return names

        if self.config.provider == "gemini":
            base_url = self._endpoint_url("models")
            models_out: list[str] = []
            seen_models: set[str] = set()
            next_token: str | None = None
            for _page in range(5):
                url = (
                    f"{base_url}?pageToken={quote(next_token, safe='')}"
                    if next_token
                    else base_url
                )
                response = self._request("GET", url)
                try:
                    payload = response.json()
                except ValueError as exc:
                    raise LocalLLMError(
                        f"Invalid JSON returned by {url}: {exc}",
                        status_code=response.status_code,
                        provider=self.config.provider,
                        endpoint=url,
                    ) from exc
                finally:
                    response.close()

                if not isinstance(payload, dict):
                    break
                raw_items = payload.get("models")
                if isinstance(raw_items, list):
                    for item in raw_items:
                        if isinstance(item, dict):
                            methods = item.get("supportedGenerationMethods")
                            if (
                                isinstance(methods, list)
                                and methods
                                and "generateContent" not in methods
                            ):
                                continue
                            candidate = item.get("name") or item.get("id")
                        elif isinstance(item, str):
                            candidate = item
                        else:
                            candidate = None
                        if isinstance(candidate, str):
                            cleaned = self._normalize_gemini_model_id(candidate)
                            if cleaned and cleaned not in seen_models:
                                seen_models.add(cleaned)
                                models_out.append(cleaned)
                raw_next = payload.get("nextPageToken")
                next_token = str(raw_next).strip() if isinstance(raw_next, str) else ""
                if not next_token:
                    break
            return models_out

        url = self._endpoint_url("models")
        response = self._request("GET", url)
        try:
            payload = response.json()
        except ValueError as exc:
            raise LocalLLMError(
                f"Invalid JSON returned by {url}: {exc}",
                status_code=response.status_code,
                provider=self.config.provider,
                endpoint=url,
            ) from exc
        finally:
            response.close()

        models: list[str] = []
        seen: set[str] = set()
        if isinstance(payload, dict):
            raw_items = (
                payload.get("models")
                if self.config.provider == "ollama"
                else payload.get("data")
            )
            if isinstance(raw_items, list):
                for item in raw_items:
                    if isinstance(item, dict):
                        candidate = (
                            item.get("name") or item.get("model")
                            if self.config.provider == "ollama"
                            else item.get("id") or item.get("name")
                        )
                    elif isinstance(item, str):
                        candidate = item
                    else:
                        candidate = None
                    if isinstance(candidate, str):
                        cleaned = candidate.strip()
                        if cleaned and cleaned not in seen:
                            seen.add(cleaned)
                            models.append(cleaned)
        return models

    def check_connection(self) -> dict[str, Any]:
        """Probe the configured LLM or Microsoft Copilot endpoint and return a health summary."""
        if self.is_copilot_provider:
            transport = self._get_copilot_transport()
            result = transport.check_connection()
            if result.get("ok"):
                presets = self.list_models()
                existing = list(result.get("models") or [])
                merged = list(dict.fromkeys([*presets, *existing]))
                result["models"] = merged
            return result

        try:
            models = self.list_models()
            return {
                "ok": True,
                "provider": self.config.provider,
                "base_url": self.config.base_url,
                "models": models,
                "error": None,
            }
        except LocalLLMError as exc:
            return {
                "ok": False,
                "provider": self.config.provider,
                "base_url": self.config.base_url,
                "models": [],
                "error": str(exc),
            }

    @staticmethod
    def _normalize_tool_calls(raw_tool_calls: Any) -> list[dict[str, Any]]:
        """Normalize Ollama or OpenAI tool_calls into canonical OpenAI function-call dicts."""
        if not isinstance(raw_tool_calls, Sequence) or isinstance(raw_tool_calls, (str, bytes)):
            return []
        normalized: list[dict[str, Any]] = []
        for idx, item in enumerate(raw_tool_calls, start=1):
            if not isinstance(item, Mapping):
                continue
            fn_raw = item.get("function")
            fn = fn_raw if isinstance(fn_raw, Mapping) else item
            name = str(fn.get("name") or "").strip()
            if not name:
                continue
            raw_args = fn.get("arguments")
            if isinstance(raw_args, Mapping):
                args_str = json.dumps(dict(raw_args), ensure_ascii=False, default=str)
            elif isinstance(raw_args, str):
                args_str = raw_args.strip() or "{}"
            elif raw_args is None:
                args_str = "{}"
            else:
                args_str = json.dumps(raw_args, ensure_ascii=False, default=str)
            call_id = str(item.get("id") or f"call_{idx}").strip() or f"call_{idx}"
            normalized.append(
                {
                    "id": call_id,
                    "type": "function",
                    "function": {"name": name, "arguments": args_str},
                }
            )
        return normalized

    def _format_outgoing_message(self, msg: Mapping[str, Any]) -> dict[str, Any]:
        """Format a canonical message dict for Ollama or OpenAI-compatible chat endpoints."""
        role = str(msg.get("role") or "user").strip()
        raw_content = msg.get("content")
        content = "" if raw_content is None else str(raw_content)
        out: dict[str, Any] = {"role": role, "content": content}

        if role == "assistant":
            raw_tcs = msg.get("tool_calls")
            if isinstance(raw_tcs, Sequence) and not isinstance(raw_tcs, (str, bytes)) and raw_tcs:
                if self.config.provider == "ollama":
                    ollama_tcs: list[dict[str, Any]] = []
                    for tc in raw_tcs:
                        if not isinstance(tc, Mapping):
                            continue
                        fn_raw = tc.get("function")
                        fn = fn_raw if isinstance(fn_raw, Mapping) else tc
                        name = str(fn.get("name") or "").strip()
                        if not name:
                            continue
                        raw_args = fn.get("arguments")
                        args_dict: dict[str, Any] = {}
                        if isinstance(raw_args, Mapping):
                            args_dict = dict(raw_args)
                        elif isinstance(raw_args, str):
                            stripped_args = raw_args.strip()
                            if stripped_args:
                                try:
                                    parsed_args = json.loads(stripped_args)
                                    if isinstance(parsed_args, Mapping):
                                        args_dict = dict(parsed_args)
                                except ValueError:
                                    args_dict = {}
                        ollama_tcs.append({"function": {"name": name, "arguments": args_dict}})
                    if ollama_tcs:
                        out["tool_calls"] = ollama_tcs
                else:
                    norm_tcs = self._normalize_tool_calls(raw_tcs)
                    if norm_tcs:
                        out["tool_calls"] = norm_tcs
        elif role == "tool":
            if self.config.provider == "ollama":
                tool_name = msg.get("tool_name") or msg.get("name")
                if tool_name:
                    out["tool_name"] = str(tool_name)
            else:
                if msg.get("tool_call_id"):
                    out["tool_call_id"] = str(msg["tool_call_id"])
                tool_name = msg.get("name") or msg.get("tool_name")
                if tool_name:
                    out["name"] = str(tool_name)

        return out

    @classmethod
    def _sanitize_gemini_schema(cls, schema: Any) -> Any:
        """Recursively strip JSON Schema fields unsupported by Gemini functionDeclarations."""
        if isinstance(schema, list):
            return [cls._sanitize_gemini_schema(item) for item in schema]
        if not isinstance(schema, Mapping):
            return schema

        unsupported = {
            "additionalProperties",
            "$schema",
            "$id",
            "$defs",
            "definitions",
            "title",
            "default",
            "examples",
        }
        cleaned: dict[str, Any] = {}
        for key, val in schema.items():
            if key in unsupported:
                continue
            if key == "type" and isinstance(val, list):
                non_null = [t for t in val if isinstance(t, str) and t != "null"]
                if non_null:
                    cleaned["type"] = non_null[0]
                if "null" in val:
                    cleaned["nullable"] = True
            elif key == "properties" and isinstance(val, Mapping):
                cleaned["properties"] = {
                    str(prop_k): cls._sanitize_gemini_schema(prop_v)
                    for prop_k, prop_v in val.items()
                }
            elif key == "items":
                cleaned["items"] = cls._sanitize_gemini_schema(val)
            else:
                cleaned[key] = val
        return cleaned

    @classmethod
    def _build_gemini_tools(cls, tools: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        """Convert OpenAI-style tool schemas into Gemini ``functionDeclarations``."""
        declarations: list[dict[str, Any]] = []
        for tool in tools:
            if not isinstance(tool, Mapping):
                continue
            fn_raw = tool.get("function")
            fn = fn_raw if isinstance(fn_raw, Mapping) else tool
            name = str(fn.get("name") or "").strip()
            if not name:
                continue
            decl: dict[str, Any] = {"name": name}
            desc = fn.get("description")
            if isinstance(desc, str) and desc.strip():
                decl["description"] = desc.strip()
            params = fn.get("parameters")
            if isinstance(params, Mapping) and params:
                sanitized = cls._sanitize_gemini_schema(params)
                if isinstance(sanitized, dict) and sanitized:
                    decl["parameters"] = sanitized
            declarations.append(decl)
        return [{"functionDeclarations": declarations}] if declarations else []

    @staticmethod
    def _build_gemini_tool_config(
        tool_choice: str | Mapping[str, Any] | None,
    ) -> dict[str, Any] | None:
        if tool_choice is None:
            return None
        if isinstance(tool_choice, str):
            mode_map = {"none": "NONE", "auto": "AUTO", "required": "ANY", "any": "ANY"}
            mapped = mode_map.get(tool_choice.strip().lower())
            if mapped:
                return {"functionCallingConfig": {"mode": mapped}}
            return None
        if isinstance(tool_choice, Mapping):
            fn_raw = tool_choice.get("function")
            fn = fn_raw if isinstance(fn_raw, Mapping) else tool_choice
            name = str(fn.get("name") or "").strip()
            if name:
                return {
                    "functionCallingConfig": {
                        "mode": "ANY",
                        "allowedFunctionNames": [name],
                    }
                }
        return None

    def _build_gemini_payload(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        system_prompt: str | None,
        temperature: float,
        max_tokens: int | None,
        tools: Sequence[Mapping[str, Any]],
        tool_choice: str | Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        """Translate canonical chat messages & tools into a Gemini generateContent payload."""
        system_parts: list[str] = []
        clean_system = (system_prompt or "").strip()
        if clean_system:
            system_parts.append(clean_system)

        contents: list[dict[str, Any]] = []

        def _append_turn(gemini_role: str, parts: list[dict[str, Any]]) -> None:
            if not parts:
                return
            if contents and contents[-1]["role"] == gemini_role:
                contents[-1]["parts"].extend(parts)
            else:
                contents.append({"role": gemini_role, "parts": parts})

        for msg in messages:
            role = str(msg.get("role") or "user").strip().lower()
            raw_content = msg.get("content")
            content_text = "" if raw_content is None else str(raw_content)

            if role == "system":
                stripped_sys = content_text.strip()
                if stripped_sys and stripped_sys not in system_parts:
                    system_parts.append(stripped_sys)
                continue

            if role in ("assistant", "model"):
                parts: list[dict[str, Any]] = []
                if content_text:
                    parts.append({"text": content_text})
                raw_tcs = msg.get("tool_calls")
                if (
                    isinstance(raw_tcs, Sequence)
                    and not isinstance(raw_tcs, (str, bytes))
                    and raw_tcs
                ):
                    for tc in raw_tcs:
                        if not isinstance(tc, Mapping):
                            continue
                        fn_raw = tc.get("function")
                        fn = fn_raw if isinstance(fn_raw, Mapping) else tc
                        name = str(fn.get("name") or "").strip()
                        if not name:
                            continue
                        raw_args = fn.get("arguments")
                        args_dict: dict[str, Any] = {}
                        if isinstance(raw_args, Mapping):
                            args_dict = dict(raw_args)
                        elif isinstance(raw_args, str):
                            stripped_args = raw_args.strip()
                            if stripped_args:
                                try:
                                    parsed_args = json.loads(stripped_args)
                                    if isinstance(parsed_args, Mapping):
                                        args_dict = dict(parsed_args)
                                except ValueError:
                                    args_dict = {}
                        fc_part: dict[str, Any] = {
                            "functionCall": {"name": name, "args": args_dict}
                        }
                        sig = tc.get("thoughtSignature") or tc.get("thought_signature")
                        if isinstance(sig, str) and sig:
                            fc_part["thoughtSignature"] = sig
                        parts.append(fc_part)
                _append_turn("model", parts)
                continue

            if role == "tool":
                tool_name = str(msg.get("name") or msg.get("tool_name") or "tool").strip() or "tool"
                resp_obj: dict[str, Any]
                stripped_content = content_text.strip()
                if stripped_content:
                    try:
                        parsed_val = json.loads(stripped_content)
                        if isinstance(parsed_val, Mapping):
                            resp_obj = dict(parsed_val)
                        else:
                            resp_obj = {"result": parsed_val}
                    except ValueError:
                        resp_obj = {"result": content_text}
                else:
                    resp_obj = {"result": ""}
                _append_turn(
                    "user",
                    [{"functionResponse": {"name": tool_name, "response": resp_obj}}],
                )
                continue

            # Default: user message
            _append_turn("user", [{"text": content_text}])

        generation_config: dict[str, Any] = {"temperature": temperature}
        if max_tokens is not None:
            generation_config["maxOutputTokens"] = max_tokens

        payload: dict[str, Any] = {
            "contents": contents,
            "generationConfig": generation_config,
        }
        if system_parts:
            payload["systemInstruction"] = {"parts": [{"text": "\n\n".join(system_parts)}]}
        if tools:
            gemini_tools = self._build_gemini_tools(tools)
            if gemini_tools:
                payload["tools"] = gemini_tools
                tool_cfg = self._build_gemini_tool_config(tool_choice)
                if tool_cfg is not None:
                    payload["toolConfig"] = tool_cfg
        return payload

    @staticmethod
    def _extract_gemini_parts(
        candidate: Mapping[str, Any],
        *,
        start_call_idx: int = 1,
        thought_chunks_out: list[str] | None = None,
    ) -> tuple[str, list[dict[str, Any]]]:
        """Extract visible text and normalized tool calls from a Gemini candidate."""
        content_obj = candidate.get("content")
        if not isinstance(content_obj, Mapping):
            return "", []
        parts = content_obj.get("parts")
        if not isinstance(parts, Sequence) or isinstance(parts, (str, bytes)):
            return "", []

        text_chunks: list[str] = []
        tool_calls: list[dict[str, Any]] = []
        call_idx = start_call_idx
        for part in parts:
            if not isinstance(part, Mapping):
                continue
            if part.get("thought") is True:
                thought_txt = part.get("text")
                if thought_chunks_out is not None and isinstance(thought_txt, str) and thought_txt:
                    thought_chunks_out.append(thought_txt)
                continue
            text_val = part.get("text")
            if isinstance(text_val, str) and text_val:
                text_chunks.append(text_val)
            fc = part.get("functionCall")
            if isinstance(fc, Mapping):
                name = str(fc.get("name") or "").strip()
                if not name:
                    continue
                raw_args = fc.get("args")
                if isinstance(raw_args, Mapping):
                    args_str = json.dumps(dict(raw_args), ensure_ascii=False, default=str)
                elif raw_args is None:
                    args_str = "{}"
                else:
                    args_str = json.dumps(raw_args, ensure_ascii=False, default=str)
                tc_entry: dict[str, Any] = {
                    "id": f"call_{call_idx}",
                    "type": "function",
                    "function": {"name": name, "arguments": args_str},
                }
                sig = part.get("thoughtSignature")
                if isinstance(sig, str) and sig:
                    tc_entry["thoughtSignature"] = sig
                tool_calls.append(tc_entry)
                call_idx += 1
        return "".join(text_chunks), tool_calls

    def chat(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        model: str | None = None,
        system_prompt: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        stream_callback: Callable[[str], None] | None = None,
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
        conversation_id: str | None = None,
        tools: Sequence[Mapping[str, Any]] | None = None,
        tool_choice: str | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Send a chat completion request (streaming or non-streaming)."""
        if not messages:
            raise LocalLLMConfigError("At least one chat message is required.")

        if self.config.provider not in SUPPORTED_LLM_PROVIDERS:
            from soclens.ai_providers.registry import get_ai_provider

            plugin = get_ai_provider(self.config.provider)
            if plugin is not None and not plugin.is_builtin_transport:
                return plugin.chat_turn(
                    self,
                    messages,
                    model=model,
                    system_prompt=system_prompt,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    tools=tools,
                    tool_choice=tool_choice,
                    stream_callback=stream_callback,
                    thinking_callback=thinking_callback,
                    status_callback=status_callback,
                    conversation_id=conversation_id,
                )

        if self.is_copilot_provider:
            raw_model_arg = model
            explicit_label = normalize_llm_model_name(model)
            config_label = normalize_llm_model_name(self.config.model)
            selected_label = explicit_label or config_label or self._default_copilot_model_label()
            fallback_reason = ""
            if explicit_label is None:
                if raw_model_arg is not None and str(raw_model_arg).strip():
                    fallback_reason = f"sentinel_model:{str(raw_model_arg).strip()}"
                elif config_label is None:
                    fallback_reason = "default_copilot_label"
            logger.info(
                "LocalLLMClient.chat provider=%s selected_model=%s fallback_reason=%s",
                self.config.provider,
                selected_label,
                fallback_reason or "none",
            )
            last_role = str(messages[-1].get("role") or "").strip().lower()
            if last_role == "tool":
                trailing_tools: list[Mapping[str, Any]] = []
                for msg in reversed(messages):
                    if str(msg.get("role") or "").strip().lower() == "tool":
                        trailing_tools.append(msg)
                    else:
                        break
                trailing_tools.reverse()
                tool_blocks: list[str] = []
                for tmsg in trailing_tools:
                    tname = str(tmsg.get("name") or tmsg.get("tool_name") or "tool").strip()
                    tcontent = str(tmsg.get("content") or "").strip()
                    if "<tool_result" in tcontent or "[Tool Result" in tcontent:
                        tool_blocks.append(tcontent)
                    else:
                        tool_blocks.append(f"[Tool Result: {tname}]\n{tcontent}")
                latest_user = "\n\n".join(b for b in tool_blocks if b).strip()
                if not latest_user:
                    latest_user = str(messages[-1].get("content") or "").strip()
            else:
                # Extract latest user prompt and, when no server conversation_id exists,
                # preserve bounded prior conversation turns so multi-turn context isn't lost.
                latest_idx = -1
                latest_user = ""
                for idx in range(len(messages) - 1, -1, -1):
                    msg = messages[idx]
                    if str(msg.get("role") or "user").strip().lower() == "user":
                        candidate = str(msg.get("content") or "").strip()
                        if candidate:
                            latest_idx = idx
                            latest_user = candidate
                            break
                if not latest_user:
                    latest_idx = len(messages) - 1
                    latest_user = str(messages[-1].get("content") or "").strip()

                prior_block = ""
                active_conv_id = (conversation_id or "").strip() or self.conversation_id
                if not active_conv_id and latest_idx > 0:
                    history_lines: list[str] = []
                    total_chars = 0
                    for prev in messages[max(0, latest_idx - 8) : latest_idx]:
                        role = str(prev.get("role") or "").strip().lower()
                        if role not in ("user", "assistant"):
                            continue
                        content_str = str(prev.get("content") or "").strip()
                        if not content_str:
                            continue
                        label = "Analyst" if role == "user" else "Assistant"
                        snippet = content_str[:800]
                        entry = f"{label}: {snippet}"
                        if total_chars + len(entry) > 3600:
                            break
                        history_lines.append(entry)
                        total_chars += len(entry)
                    if history_lines:
                        prior_block = "[Prior Conversation Context]\n" + "\n".join(history_lines)

                if prior_block:
                    latest_user = f"{prior_block}\n\n[Current Turn]\n{latest_user}"

            clean_system = (system_prompt or "").strip()
            freeform_sys = SOC_PROMPT_TEMPLATES["freeform"]["system_prompt"].strip()
            if clean_system and clean_system != freeform_sys:
                turn_text = f"[Analyst Instructions]\n{clean_system}\n\n{latest_user}"
            else:
                turn_text = latest_user

            transport = self._get_copilot_transport()
            turn_kwargs: dict[str, Any] = {
                "conversation_id": conversation_id,
                "stream_callback": stream_callback,
                "model_label": selected_label,
            }
            try:
                turn_sig = inspect.signature(transport.send_turn)
                accepts_var_kw = any(
                    p.kind == inspect.Parameter.VAR_KEYWORD
                    for p in turn_sig.parameters.values()
                )
                if accepts_var_kw or "thinking_callback" in turn_sig.parameters:
                    turn_kwargs["thinking_callback"] = thinking_callback
                if accepts_var_kw or "status_callback" in turn_sig.parameters:
                    turn_kwargs["status_callback"] = status_callback
            except (TypeError, ValueError):
                if isinstance(transport, CopilotStudioD2ETransport):
                    turn_kwargs["thinking_callback"] = thinking_callback
            copilot_res = transport.send_turn(turn_text, **turn_kwargs)
            if isinstance(copilot_res, dict) and isinstance(copilot_res.get("content"), str):
                vis_cp, think_cp = _extract_think_tags(copilot_res["content"])
                if think_cp:
                    copilot_res = dict(copilot_res)
                    copilot_res["content"] = vis_cp
                    existing_think = str(copilot_res.get("thinking") or "").strip()
                    if existing_think and think_cp not in existing_think:
                        copilot_res["thinking"] = f"{existing_think}\n{think_cp}"
                    elif not existing_think:
                        copilot_res["thinking"] = think_cp
                    if not vis_cp.strip():
                        copilot_res["thinking_only"] = True
                        copilot_res["done"] = False
                    if thinking_callback is not None:
                        thinking_callback(think_cp)
            return copilot_res

        raw_model_arg = model
        explicit_model = normalize_llm_model_name(model)
        config_model = normalize_llm_model_name(self.config.model)
        fallback_reason = ""
        if explicit_model:
            selected_model = explicit_model
        elif config_model:
            selected_model = config_model
            if raw_model_arg is not None and str(raw_model_arg).strip():
                fallback_reason = f"sentinel_model:{str(raw_model_arg).strip()}"
            elif raw_model_arg is not None:
                fallback_reason = "empty_model_arg"
        elif self.config.provider == "gemini":
            selected_model = DEFAULT_GEMINI_MODEL
            if raw_model_arg is not None and str(raw_model_arg).strip():
                fallback_reason = f"sentinel_model:{str(raw_model_arg).strip()}"
            else:
                fallback_reason = "gemini_default_fallback"
        else:
            selected_model = ""
        if not selected_model:
            raise LocalLLMConfigError(
                "No local LLM model specified. Set 'Default AI / LLM Model' in Settings (0), "
                "set RF_LLM_MODEL, or pass model explicitly."
            )
        if fallback_reason:
            logger.warning(
                "LocalLLMClient.chat provider=%s selected_model=%s fallback_reason=%s",
                self.config.provider,
                selected_model,
                fallback_reason,
            )
        else:
            logger.info(
                "LocalLLMClient.chat provider=%s selected_model=%s fallback_reason=none",
                self.config.provider,
                selected_model,
            )

        eff_temp = self.config.temperature if temperature is None else float(temperature)
        eff_max_tokens = self.config.max_tokens if max_tokens is None else int(max_tokens)
        streaming = stream_callback is not None
        tool_list = [dict(t) for t in tools] if tools else []

        if self.config.provider == "gemini":
            url = self._endpoint_url(
                "chat_stream" if streaming else "chat", model=selected_model
            )
            payload = self._build_gemini_payload(
                messages,
                system_prompt=system_prompt,
                temperature=eff_temp,
                max_tokens=eff_max_tokens,
                tools=tool_list,
                tool_choice=tool_choice,
            )
        else:
            full_messages: list[dict[str, Any]] = []
            clean_system = (system_prompt or "").strip()
            if clean_system:
                if not (
                    messages
                    and messages[0].get("role") == "system"
                    and str(messages[0].get("content") or "").strip() == clean_system
                ):
                    full_messages.append({"role": "system", "content": clean_system})
            for msg in messages:
                full_messages.append(self._format_outgoing_message(msg))

            url = self._endpoint_url("chat")
            if self.config.provider == "ollama":
                options: dict[str, Any] = {"temperature": eff_temp}
                if eff_max_tokens is not None:
                    options["num_predict"] = eff_max_tokens
                payload = {
                    "model": selected_model,
                    "messages": full_messages,
                    "stream": streaming,
                    "options": options,
                }
                if tool_list:
                    payload["tools"] = tool_list
            else:
                payload = {
                    "model": selected_model,
                    "messages": full_messages,
                    "stream": streaming,
                    "temperature": eff_temp,
                }
                if eff_max_tokens is not None:
                    payload["max_tokens"] = eff_max_tokens
                if tool_list:
                    payload["tools"] = tool_list
                    if tool_choice is not None:
                        payload["tool_choice"] = (
                            dict(tool_choice) if isinstance(tool_choice, Mapping) else tool_choice
                        )

        response = self._request(
            "POST",
            url,
            json_payload=payload,
            stream=streaming,
            status_callback=status_callback,
        )
        try:
            if streaming:
                res = self._consume_stream(
                    response,
                    selected_model=selected_model,
                    url=url,
                    stream_callback=stream_callback,
                    thinking_callback=thinking_callback,
                    status_callback=status_callback,
                )
                self._check_cancelled(url)
                return res
            res = self._consume_non_stream(
                response,
                selected_model=selected_model,
                url=url,
                thinking_callback=thinking_callback,
                status_callback=status_callback,
            )
            self._check_cancelled(url)
            return res
        finally:
            response.close()

    def _consume_non_stream(
        self,
        response: requests.Response,
        *,
        selected_model: str,
        url: str,
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        try:
            data = response.json()
        except ValueError as exc:
            raise LocalLLMError(
                f"Invalid JSON response from {url}: {exc}",
                status_code=response.status_code,
                provider=self.config.provider,
                endpoint=url,
            ) from exc

        if not isinstance(data, dict):
            raise LocalLLMError(
                f"Unexpected non-object response from {url}.",
                status_code=response.status_code,
                provider=self.config.provider,
                endpoint=url,
            )

        raw_tool_calls: Any = None
        pre_normalized_tcs: list[dict[str, Any]] | None = None
        thinking_parts: list[str] = []
        if self.config.provider == "ollama":
            msg = data.get("message")
            content = ""
            if isinstance(msg, Mapping):
                content, part_think = _split_openai_content_parts(msg.get("content"), is_delta=False)
                if part_think:
                    thinking_parts.append(part_think)
                raw_tool_calls = msg.get("tool_calls")
                extra_think = _extract_first_reasoning(msg, _REASONING_KEYS_OLLAMA, is_delta=False)
                if extra_think:
                    thinking_parts.append(extra_think)
            if not thinking_parts:
                top_think = _extract_first_reasoning(data, _REASONING_KEYS_OLLAMA, is_delta=False)
                if top_think:
                    thinking_parts.append(top_think)
            resp_model = str(data.get("model") or selected_model)
            done = bool(data.get("done", True))
        elif self.config.provider == "gemini":
            candidates = data.get("candidates")
            content = ""
            pre_normalized_tcs = []
            if isinstance(candidates, list) and candidates and isinstance(candidates[0], Mapping):
                content, pre_normalized_tcs = self._extract_gemini_parts(
                    candidates[0],
                    thought_chunks_out=thinking_parts,
                )
            else:
                feedback = data.get("promptFeedback")
                if isinstance(feedback, Mapping) and feedback.get("blockReason"):
                    raise LocalLLMError(
                        f"Gemini blocked the request: {feedback.get('blockReason')}",
                        status_code=response.status_code,
                        provider=self.config.provider,
                        endpoint=url,
                    )
            resp_model = str(data.get("modelVersion") or selected_model)
            done = True
        else:
            choices = data.get("choices")
            content = ""
            if isinstance(choices, list) and choices:
                first = choices[0]
                if isinstance(first, Mapping):
                    msg = first.get("message")
                    if isinstance(msg, Mapping):
                        content, part_think = _split_openai_content_parts(msg.get("content"), is_delta=False)
                        if part_think:
                            thinking_parts.append(part_think)
                        raw_tool_calls = msg.get("tool_calls")
                        extra_think = _extract_first_reasoning(msg, _REASONING_KEYS_OPENAI, is_delta=False)
                        if extra_think:
                            thinking_parts.append(extra_think)
                    if not thinking_parts:
                        first_think = _extract_first_reasoning(first, _REASONING_KEYS_OPENAI, is_delta=False)
                        if first_think:
                            thinking_parts.append(first_think)
            if not thinking_parts:
                top_think = _extract_first_reasoning(data, _REASONING_KEYS_OPENAI, is_delta=False)
                if top_think:
                    thinking_parts.append(top_think)
            resp_model = str(data.get("model") or selected_model)
            done = True

        visible_content, tag_thinking = _extract_think_tags(content)
        if tag_thinking:
            thinking_parts.append(tag_thinking)
        combined_thinking = "\n".join(p for p in thinking_parts if p)

        if combined_thinking and thinking_callback is not None:
            thinking_callback(combined_thinking)

        normalized_tcs = (
            pre_normalized_tcs
            if pre_normalized_tcs is not None
            else self._normalize_tool_calls(raw_tool_calls)
        )
        thinking_only = bool(combined_thinking and not visible_content.strip() and not normalized_tcs)
        if thinking_only:
            done = False

        result: dict[str, Any] = {
            "content": visible_content,
            "model": resp_model,
            "provider": self.config.provider,
            "done": done,
            "raw": data,
        }
        if combined_thinking:
            result["thinking"] = combined_thinking
        if thinking_only:
            result["thinking_only"] = True
        if normalized_tcs:
            result["tool_calls"] = normalized_tcs
        if status_callback is not None:
            try:
                if normalized_tcs:
                    names = ", ".join(
                        str((tc.get("function") or {}).get("name") or tc.get("name") or "tool")
                        for tc in normalized_tcs[:3]
                        if isinstance(tc, Mapping)
                    )
                    if names:
                        status_callback(f"Preparing tool call: {names}…")
                elif thinking_only:
                    status_callback(f"{self.config.provider} ({resp_model}) emitted reasoning only…")
            except Exception:
                pass
        return result

    def _consume_stream(
        self,
        response: requests.Response,
        *,
        selected_model: str,
        url: str,
        stream_callback: Callable[[str], None] | None,
        thinking_callback: Callable[[str], None] | None = None,
        status_callback: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        chunks: list[str] = []
        thinking_chunks: list[str] = []
        raw_events: list[dict[str, Any]] = []
        ollama_tool_calls: list[dict[str, Any]] = []
        gemini_tool_calls: list[dict[str, Any]] = []
        openai_tool_call_acc: dict[int, dict[str, Any]] = {}
        resp_model = selected_model
        done = False
        think_splitter = _ThinkTagStreamSplitter()
        emitted_tool_prep: set[str] = set()

        def _notify_status(msg: str) -> None:
            if status_callback is None or not msg:
                return
            try:
                status_callback(msg)
            except Exception:
                pass

        def _announce_tool_prep(tool_name: str) -> None:
            clean = str(tool_name or "").strip()
            if not clean or clean in emitted_tool_prep:
                return
            emitted_tool_prep.add(clean)
            _notify_status(f"Preparing tool call: {clean}…")

        def _emit_think(delta: str) -> None:
            if not delta:
                return
            thinking_chunks.append(delta)
            if thinking_callback is not None:
                thinking_callback(delta)

        def _emit_content_with_think_split(raw_delta: str) -> None:
            if not raw_delta:
                return
            vis_delta, tag_think = think_splitter.feed(raw_delta)
            if tag_think:
                _emit_think(tag_think)
            if vis_delta:
                chunks.append(vis_delta)
                if stream_callback is not None:
                    stream_callback(vis_delta)

        for raw_line in iter_cancellable_lines(response, self._stop_event):
            if self._stop_event.is_set():
                done = False
                break
            if raw_line is None:
                continue
            line = raw_line.decode("utf-8", errors="replace") if isinstance(raw_line, bytes) else raw_line
            stripped = line.strip()
            if not stripped:
                continue

            if self.config.provider == "ollama":
                try:
                    event = json.loads(stripped)
                except ValueError as exc:
                    raise LocalLLMError(
                        f"Malformed Ollama NDJSON chunk from {url}: {exc}",
                        provider=self.config.provider,
                        endpoint=url,
                    ) from exc
                if not isinstance(event, dict):
                    continue
                raw_events.append(event)
                if event.get("model"):
                    resp_model = str(event["model"])
                msg = event.get("message")
                if isinstance(msg, Mapping):
                    t_val = _extract_first_reasoning(msg, _REASONING_KEYS_OLLAMA, is_delta=True)
                    if t_val:
                        _emit_think(t_val)
                    delta_text, part_think = _split_openai_content_parts(msg.get("content"), is_delta=True)
                    if part_think:
                        _emit_think(part_think)
                    if delta_text:
                        _emit_content_with_think_split(delta_text)
                    chunk_tcs = msg.get("tool_calls")
                    if isinstance(chunk_tcs, list):
                        for tc in chunk_tcs:
                            if not isinstance(tc, Mapping):
                                continue
                            tc_dict = dict(tc)
                            ollama_tool_calls.append(tc_dict)
                            fn = tc_dict.get("function")
                            tc_name = fn.get("name") if isinstance(fn, Mapping) else tc_dict.get("name")
                            if tc_name:
                                _announce_tool_prep(str(tc_name))
                if event.get("done"):
                    done = True
                    break
            elif self.config.provider == "gemini":
                if stripped.startswith(":"):
                    continue
                if stripped.startswith("data:"):
                    data_str = stripped[5:].strip()
                else:
                    data_str = stripped
                if data_str == "[DONE]":
                    done = True
                    break
                try:
                    event = json.loads(data_str)
                except ValueError as exc:
                    raise LocalLLMError(
                        f"Malformed Gemini SSE chunk from {url}: {exc}",
                        provider=self.config.provider,
                        endpoint=url,
                    ) from exc
                if not isinstance(event, dict):
                    continue
                raw_events.append(event)
                if event.get("modelVersion"):
                    resp_model = str(event["modelVersion"])
                candidates = event.get("candidates")
                if (
                    isinstance(candidates, list)
                    and candidates
                    and isinstance(candidates[0], Mapping)
                ):
                    cand = candidates[0]
                    chunk_thoughts: list[str] = []
                    delta_text, chunk_tcs = self._extract_gemini_parts(
                        cand,
                        start_call_idx=len(gemini_tool_calls) + 1,
                        thought_chunks_out=chunk_thoughts,
                    )
                    for t_chunk in chunk_thoughts:
                        _emit_think(t_chunk)
                    if delta_text:
                        _emit_content_with_think_split(delta_text)
                    if chunk_tcs:
                        gemini_tool_calls.extend(chunk_tcs)
                        for g_tc in chunk_tcs:
                            fn = g_tc.get("function") if isinstance(g_tc, Mapping) else None
                            tc_name = fn.get("name") if isinstance(fn, Mapping) else ""
                            if tc_name:
                                _announce_tool_prep(str(tc_name))
                    if cand.get("finishReason") is not None:
                        done = True
            else:
                if stripped.startswith(":"):
                    continue
                if stripped.startswith("data:"):
                    data_str = stripped[5:].strip()
                else:
                    data_str = stripped
                if data_str == "[DONE]":
                    done = True
                    break
                try:
                    event = json.loads(data_str)
                except ValueError as exc:
                    raise LocalLLMError(
                        f"Malformed OpenAI SSE chunk from {url}: {exc}",
                        provider=self.config.provider,
                        endpoint=url,
                    ) from exc
                if not isinstance(event, dict):
                    continue
                raw_events.append(event)
                if event.get("model"):
                    resp_model = str(event["model"])
                choices = event.get("choices")
                if isinstance(choices, list) and choices:
                    first = choices[0]
                    if isinstance(first, Mapping):
                        delta_obj = first.get("delta")
                        if isinstance(delta_obj, Mapping):
                            t_val = _extract_first_reasoning(delta_obj, _REASONING_KEYS_OPENAI, is_delta=True)
                            if not t_val:
                                t_val = _extract_first_reasoning(first, _REASONING_KEYS_OPENAI, is_delta=True)
                            if t_val:
                                _emit_think(t_val)
                            delta_text, part_think = _split_openai_content_parts(
                                delta_obj.get("content"),
                                is_delta=True,
                            )
                            if part_think:
                                _emit_think(part_think)
                            if delta_text:
                                _emit_content_with_think_split(delta_text)
                            delta_tcs = delta_obj.get("tool_calls")
                            if isinstance(delta_tcs, list):
                                for frag in delta_tcs:
                                    if not isinstance(frag, Mapping):
                                        continue
                                    raw_idx = frag.get("index", 0)
                                    idx = (
                                        raw_idx
                                        if isinstance(raw_idx, int)
                                        and not isinstance(raw_idx, bool)
                                        else 0
                                    )
                                    acc_entry = openai_tool_call_acc.setdefault(
                                        idx,
                                        {
                                            "id": "",
                                            "type": "function",
                                            "function": {"name": "", "arguments": ""},
                                        },
                                    )
                                    if frag.get("id"):
                                        acc_entry["id"] = str(frag["id"])
                                    if frag.get("type"):
                                        acc_entry["type"] = str(frag["type"])
                                    frag_fn = frag.get("function")
                                    if isinstance(frag_fn, Mapping):
                                        if frag_fn.get("name"):
                                            fn_name = str(frag_fn["name"])
                                            acc_entry["function"]["name"] = fn_name
                                            _announce_tool_prep(fn_name)
                                        if frag_fn.get("arguments") is not None:
                                            frag_args = frag_fn["arguments"]
                                            if isinstance(frag_args, Mapping):
                                                acc_entry["function"]["arguments"] = json.dumps(
                                                    dict(frag_args),
                                                    ensure_ascii=False,
                                                    default=str,
                                                )
                                            else:
                                                acc_entry["function"]["arguments"] = str(
                                                    acc_entry["function"]["arguments"]
                                                ) + str(frag_args)
                        elif isinstance(first.get("message"), Mapping):
                            msg_obj = first["message"]
                            t_val = _extract_first_reasoning(msg_obj, _REASONING_KEYS_OPENAI, is_delta=True)
                            if t_val:
                                _emit_think(t_val)
                            msg_text, part_think = _split_openai_content_parts(
                                msg_obj.get("content"),
                                is_delta=True,
                            )
                            if part_think:
                                _emit_think(part_think)
                            if msg_text:
                                _emit_content_with_think_split(msg_text)
                        if first.get("finish_reason") is not None:
                            done = True

        vis_rem, think_rem = think_splitter.flush()
        if think_rem:
            _emit_think(think_rem)
        if vis_rem:
            chunks.append(vis_rem)
            if stream_callback is not None:
                stream_callback(vis_rem)

        joined_content = "".join(chunks)
        joined_thinking = "".join(thinking_chunks)
        if self.config.provider == "ollama":
            normalized_tcs = self._normalize_tool_calls(ollama_tool_calls)
        elif self.config.provider == "gemini":
            normalized_tcs = gemini_tool_calls
        else:
            ordered = [openai_tool_call_acc[k] for k in sorted(openai_tool_call_acc)]
            normalized_tcs = self._normalize_tool_calls(ordered)

        thinking_only = bool(joined_thinking and not joined_content.strip() and not normalized_tcs)
        if thinking_only:
            done = False

        result: dict[str, Any] = {
            "content": joined_content,
            "model": resp_model,
            "provider": self.config.provider,
            "done": done,
            "raw": raw_events,
        }
        if joined_thinking:
            result["thinking"] = joined_thinking
        if thinking_only:
            result["thinking_only"] = True
        if normalized_tcs:
            result["tool_calls"] = normalized_tcs
        return result

    def analyze_with_template(
        self,
        template_key: str,
        content: str,
        *,
        extra_instruction: str = "",
        model: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        stream_callback: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Run a structured SOC prompt template over the provided content."""
        key = template_key.strip().lower()
        template = SOC_PROMPT_TEMPLATES.get(key)
        if template is None:
            available = ", ".join(SOC_PROMPT_TEMPLATES.keys())
            raise LocalLLMConfigError(
                f"Unknown SOC prompt template '{template_key}'. Available: {available}"
            )

        if content.strip():
            system_prompt, user_content = build_copilot_prompt(
                key,
                content,
                extra_instruction=extra_instruction,
            )
        else:
            extra = extra_instruction.strip()
            if not extra:
                raise LocalLLMConfigError("Prompt content cannot be empty.")
            system_prompt = template["system_prompt"]
            user_content = f"Additional analyst instructions:\n{extra}"

        return self.chat(
            [{"role": "user", "content": user_content}],
            model=model,
            system_prompt=system_prompt,
            temperature=temperature,
            max_tokens=max_tokens,
            stream_callback=stream_callback,
        )

    def summarize_attack_chain(
        self,
        context: str | PivotPayload | Mapping[str, Any],
        *,
        extra_instruction: str = "",
        model: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        stream_callback: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Summarize a bundled [ES + Tenant + S1 + RF] triage context into an attack chain."""
        rendered = format_llm_copilot_context(context)
        return self.analyze_with_template(
            "summarize_attack_chain",
            rendered,
            extra_instruction=extra_instruction,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            stream_callback=stream_callback,
        )

    def draft_closing_note(
        self,
        context: str | PivotPayload | Mapping[str, Any],
        *,
        extra_instruction: str = "",
        model: str | None = None,
        temperature: float | None = None,
        max_tokens: int | None = None,
        stream_callback: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Draft a concise closing note from a bundled [ES + Tenant + S1 + RF] triage context."""
        rendered = format_llm_copilot_context(context)
        return self.analyze_with_template(
            "draft_closing_note",
            rendered,
            extra_instruction=extra_instruction,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            stream_callback=stream_callback,
        )


@dataclass(frozen=True)
class ProviderModelsResult:
    """Result of querying available models/agents from a single AI provider."""

    provider: str
    ok: bool
    models: tuple[str, ...] = ()
    base_url: str = ""
    error: str | None = None


def discover_available_ai_models(
    *,
    providers: Sequence[str] | None = None,
    selected_provider: str | None = None,
    base_url_override: str | None = None,
    gemini_api_key: str | None = None,
    llm_api_key: str | None = None,
    visible_providers: tuple[str, ...] | None = None,
    ms_copilot_auth_mode: str | None = None,
    ms_copilot_bearer_token: str | None = None,
    ms_copilot_token_endpoint: str | None = None,
    ms_copilot_directline_secret: str | None = None,
    ms_copilot_agents_json: str | None = None,
    ms_copilot_d2e_url: str | None = None,
    ms_copilot_environment_id: str | None = None,
    ms_copilot_agent_schema: str | None = None,
    ms_copilot_tenant_id: str | None = None,
    ms_copilot_client_id: str | None = None,
    ms_copilot_client_secret: str | None = None,
    ms_copilot_client_cert_path: str | None = None,
    ms_copilot_account: str | None = None,
    ms_copilot_oauth_scope: str | None = None,
    ms_copilot_authority_host: str | None = None,
    verify_ssl: bool | str | None = None,
    timeout: float = 4.0,
    stop_event: threading.Event | None = None,
) -> list[ProviderModelsResult]:
    """Query available models/agents across configured AI providers concurrently."""
    base_cfg = get_local_llm_config()
    eff_visible = visible_providers if visible_providers is not None else base_cfg.visible_providers
    allowed: set[str] = set(eff_visible) if eff_visible else set(SUPPORTED_LLM_PROVIDERS)

    norm_selected = ""
    if _clean_optional_str(selected_provider):
        try:
            norm_selected = _normalize_llm_provider(selected_provider)
        except ConfigurationError:
            norm_selected = ""

    eff_gemini_key = (
        _clean_optional_str(gemini_api_key)
        or _clean_optional_str(get_effective_setting("gemini_api_key"))
        or (_clean_optional_str(llm_api_key) if norm_selected == "gemini" else None)
    )
    eff_llm_key = _clean_optional_str(llm_api_key) or _clean_optional_str(
        get_effective_setting("rf_llm_api_key")
    )
    eff_base_override = _clean_optional_str(base_url_override)
    eff_ms_token = _clean_optional_str(ms_copilot_bearer_token) or _clean_optional_str(
        get_effective_setting("ms_copilot_bearer_token")
    )
    eff_ms_ep = _clean_optional_str(ms_copilot_token_endpoint) or _clean_optional_str(
        get_effective_setting("ms_copilot_token_endpoint")
    )
    eff_ms_dl_secret = _clean_optional_str(ms_copilot_directline_secret) or _clean_optional_str(
        get_effective_setting("ms_copilot_directline_secret")
    )
    eff_ms_d2e_url = _clean_optional_str(ms_copilot_d2e_url) or _clean_optional_str(
        get_effective_setting("ms_copilot_d2e_url")
    )
    eff_ms_env_id = _clean_optional_str(ms_copilot_environment_id) or _clean_optional_str(
        get_effective_setting("ms_copilot_environment_id")
    )
    eff_ms_schema = _clean_optional_str(ms_copilot_agent_schema) or _clean_optional_str(
        get_effective_setting("ms_copilot_agent_schema")
    )
    eff_ms_tenant = _clean_optional_str(ms_copilot_tenant_id) or _clean_optional_str(
        get_effective_setting("ms_copilot_tenant_id")
    )
    eff_ms_client = _clean_optional_str(ms_copilot_client_id) or _clean_optional_str(
        get_effective_setting("ms_copilot_client_id")
    )
    eff_ms_secret = _clean_optional_str(ms_copilot_client_secret) or _clean_optional_str(
        get_effective_setting("ms_copilot_client_secret")
    )
    eff_ms_cert = _clean_optional_str(ms_copilot_client_cert_path) or _clean_optional_str(
        get_effective_setting("ms_copilot_client_cert_path")
    )
    eff_ms_auth_mode = (
        _clean_optional_str(ms_copilot_auth_mode)
        or _clean_optional_str(get_effective_setting("ms_copilot_auth_mode"))
        or "token"
    ).lower()
    if ms_copilot_agents_json is not None:
        try:
            eff_presets: tuple[CopilotAgentPreset, ...] = parse_copilot_agent_presets(ms_copilot_agents_json)
        except ConfigurationError:
            eff_presets = ()
    else:
        eff_presets = base_cfg.agent_presets

    targets: list[str] = []
    if providers is not None:
        for raw_p in providers:
            if not _clean_optional_str(raw_p):
                continue
            try:
                norm_p = _normalize_llm_provider(raw_p)
            except ConfigurationError:
                continue
            if norm_p not in targets:
                targets.append(norm_p)
    else:
        if norm_selected:
            targets.append(norm_selected)
        if "gemini" in allowed and eff_gemini_key and "gemini" not in targets:
            targets.append("gemini")
        if "ollama" in allowed and "ollama" not in targets:
            targets.append("ollama")
        if (
            "openai" in allowed
            and "openai" not in targets
            and (
                eff_base_override
                or eff_llm_key
                or _clean_optional_str(get_effective_setting("rf_llm_base_url"))
            )
        ):
            targets.append("openai")
        has_ms_non_token_auth = (
            eff_ms_auth_mode in ("az_cli", "pac_cli")
            or (eff_ms_auth_mode in ("entra_interactive", "entra_device_code") and bool(eff_ms_client))
            or (
                eff_ms_auth_mode == "entra_client_credentials"
                and bool(eff_ms_tenant and eff_ms_client and (eff_ms_secret or eff_ms_cert))
            )
        )
        for cp in ("copilot_directline", "copilot_studio", "m365_copilot", "security_copilot"):
            if cp not in allowed or cp in targets:
                continue
            has_preset = any(preset.provider == cp for preset in eff_presets)
            has_creds = (
                (cp == "copilot_directline" and bool(eff_ms_ep or eff_ms_dl_secret))
                or (
                    cp == "copilot_studio"
                    and bool(eff_ms_d2e_url or eff_ms_ep or (eff_ms_env_id and eff_ms_schema))
                )
                or (cp in ("m365_copilot", "security_copilot") and (bool(eff_ms_token) or has_ms_non_token_auth))
            )
            if has_preset or has_creds:
                targets.append(cp)

    if not targets:
        logger.debug("AI model discovery skipped: no target providers")
        return []

    logger.debug("AI model discovery starting for providers=%s", targets)

    def _probe(prov: str) -> ProviderModelsResult:
        if stop_event is not None and stop_event.is_set():
            return ProviderModelsResult(provider=prov, ok=False, models=(), error="Cancelled")
        logger.debug("Probing AI provider=%s", prov)
        prov_base_url = (
            eff_base_override
            if (eff_base_override and (prov == norm_selected or (not norm_selected and prov in ("ollama", "openai", "copilot_studio", "copilot_directline"))))
            else None
        )
        prov_api_key = (
            eff_gemini_key
            if prov == "gemini"
            else (eff_llm_key if prov in ("ollama", "openai") else None)
        )
        try:
            cfg = get_local_llm_config(
                provider=prov,
                base_url=prov_base_url,
                api_key=prov_api_key,
                timeout=timeout,
                verify_ssl=verify_ssl,
                ms_auth_mode=ms_copilot_auth_mode,
                ms_bearer_token=ms_copilot_bearer_token,
                ms_token_endpoint=ms_copilot_token_endpoint,
                ms_directline_secret=ms_copilot_directline_secret,
                ms_d2e_url=ms_copilot_d2e_url,
                ms_environment_id=ms_copilot_environment_id,
                ms_agent_schema=ms_copilot_agent_schema,
                ms_tenant_id=ms_copilot_tenant_id,
                ms_client_id=ms_copilot_client_id,
                ms_client_secret=ms_copilot_client_secret,
                ms_client_cert_path=ms_copilot_client_cert_path,
                ms_account=ms_copilot_account,
                ms_oauth_scope=ms_copilot_oauth_scope,
                ms_authority_host=ms_copilot_authority_host,
                agent_presets=eff_presets if eff_presets else None,
            )
        except Exception as exc:
            err_msg = str(redact_sensitive_data(str(exc)))
            logger.warning("AI model discovery config failed for %s: %s", prov, err_msg)
            return ProviderModelsResult(provider=prov, ok=False, models=(), error=str(exc))

        if prov == "gemini" and not cfg.api_key:
            logger.info("AI model discovery skipped %s: No Gemini API key configured", prov)
            return ProviderModelsResult(
                provider=prov,
                ok=False,
                models=(),
                base_url=cfg.base_url,
                error="No Gemini API key configured",
            )
        try:
            with LocalLLMClient(cfg, stop_event=stop_event) as client:
                models = client.list_models()
            logger.info(
                "AI model discovery %s (%s): discovered %d model(s)",
                prov,
                cfg.base_url,
                len(models),
            )
            return ProviderModelsResult(
                provider=prov,
                ok=True,
                models=tuple(models),
                base_url=cfg.base_url,
            )
        except Exception as exc:
            err_msg = str(redact_sensitive_data(str(exc)))
            logger.warning(
                "AI model discovery failed for %s (%s): %s",
                prov,
                cfg.base_url,
                err_msg,
            )
            return ProviderModelsResult(
                provider=prov,
                ok=False,
                models=(),
                base_url=cfg.base_url,
                error=str(exc),
            )

    if len(targets) == 1:
        return [_probe(targets[0])]
    with ThreadPoolExecutor(max_workers=min(4, len(targets)), thread_name_prefix="soclens-ai-models") as pool:
        return list(pool.map(_probe, targets))
