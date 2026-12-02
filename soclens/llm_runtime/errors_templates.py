"""LLM error hierarchy, built-in SOC prompt templates, and ticket note normalizers."""

from __future__ import annotations

import logging
import re

import requests

from soclens.core_config.config import ConfigurationError

logger = logging.getLogger("soclens.llm_runtime")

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
