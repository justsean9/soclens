"""AI-first SOC knowledge distillation, lesson drafting, and Splunk environment discovery."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from typing import TYPE_CHECKING, Any

from soclens.agent_guards import PromptAndSecretGuard

if TYPE_CHECKING:
    from soclens.agent_learning import SOCLearningManager

logger = logging.getLogger("soclens.knowledge_ai")

_VALID_CATEGORIES: tuple[str, ...] = (
    "environment_fact",
    "playbook",
    "escalation_rule",
    "benign_tool",
    "watchlist",
    "takeaway",
)

# Tool names that must never pollute human-readable knowledge bodies or tags.
_FORBIDDEN_TOOL_TAG_NAMES: frozenset[str] = frozenset(
    {
        "splunk_search",
        "splunk_list_indexes",
        "splunk_list_saved_searches",
        "splunk_es_list_notables",
        "splunk_es_get_finding",
        "splunk_es_list_investigations",
        "splunk_es_list_risk_events",
        "splunk_es_lookup_asset",
        "splunk_es_lookup_identity",
        "splunk_es_query_threat_intel",
        "s1_list_threats",
        "s1_get_threat_timeline",
        "s1_list_cloud_alerts",
        "s1_list_agents",
        "s1_get_agent",
        "s1_get_agent_details",
        "s1_list_activities",
        "s1_dv_query",
        "rf_search_alerts",
        "rf_get_alert",
        "rf_search_playbook_alerts",
        "rf_get_playbook_alert",
        "rf_lookup_ioc_or_cve",
        "rf_lookup_ioc",
        "rf_search_analyst_notes",
        "rf_soar_enrich",
        "rf_links_search",
        "rf_get_watchlists",
        "rf_get_watchlist_entities",
        "osint_enrich_target",
        "unified_research_target",
        "local_search_alerts_history",
        "local_lookup_ioc_sightings",
        "local_search_soc_knowledge",
    }
)

_CORROBORATED_VIA_RE = re.compile(r"\s*\[Corroborated via:[^\]]*\]", re.IGNORECASE)
_THINK_BLOCK_RE = re.compile(r"<think\b[^>]*>.*?</think>", re.IGNORECASE | re.DOTALL)
_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)
_MD_HEADING_PREFIX_RE = re.compile(r"^\s{0,3}#{1,6}\s*")
_MD_LIST_PREFIX_RE = re.compile(r"^\s*(?:[-*•+]|(?:\d+[.)]))\s+")
_MD_DECORATION_RE = re.compile(r"(\*\*|__|`)")
_HRULE_RE = re.compile(r"^\s*([-*_])\1{2,}\s*$")
_GENERIC_HEADINGS: frozenset[str] = frozenset(
    {
        "executive summary",
        "summary",
        "overview",
        "verdict",
        "assessment",
        "findings",
        "evidence",
        "key findings",
        "analysis",
        "conclusion",
        "recommendations",
        "recommended next steps",
        "next steps",
        "timeline",
        "scope",
        "tenant & scope",
        "investigation summary",
        "triage summary",
    }
)
_GENERIC_MOCK_TEXTS: frozenset[str] = frozenset(
    {
        "soclens mock llm analysis complete.",
        "soclens synthetic agentic investigation summary.",
    }
)

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")
_HOST_RE = re.compile(
    r"\b[a-zA-Z0-9][a-zA-Z0-9_-]{1,32}\.(?:corp|prod|internal|local|example|test|lan|ad|net|org|com)(?:\.[a-zA-Z0-9_-]+)*\b",
    re.IGNORECASE,
)
_SVC_OR_ADMIN_RE = re.compile(
    r"\b(?:svc[-_][a-zA-Z0-9_.-]+|sa[-_][a-zA-Z0-9_.-]+|adm[-_][a-zA-Z0-9_.-]+|[a-zA-Z0-9_.-]+[-_](?:admin|svc))\b",
    re.IGNORECASE,
)
_SPL_INDEX_KV_RE = re.compile(
    r'\bindex\s*=\s*(?:"([^"]+)"|\'([^\']+)\'|([A-Za-z0-9_*.-]+))',
    re.IGNORECASE,
)
_TENANT_RE = re.compile(r"\bTENANT_[A-Z0-9_]+\b")
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+")

_SCANNER_HINTS: tuple[str, ...] = (
    "nessus",
    "qualys",
    "rapid7",
    "nexpose",
    "tenable",
    "openvas",
    "insightvm",
    "scanner",
    "vulnscan",
    "vuln_scan",
)
_ADMIN_HINTS: tuple[str, ...] = (
    "admin",
    "adm_",
    "adm-",
    "_adm",
    "-adm",
    "domain admin",
    "enterprise admin",
    "tier0",
    "tier-0",
    "privileged",
    "root",
    "superuser",
)
_SERVICE_ACCOUNT_HINTS: tuple[str, ...] = (
    "svc_",
    "svc-",
    "_svc",
    "-svc",
    "sa_",
    "sa-",
    "service_",
    "service-",
    "system_account",
    "automation",
    "rubrik",
    "veeam",
    "ansible",
    "terraform",
    "jenkins",
    "nagios",
    "datadog",
    "splunk_fwd",
    "backup",
)
_JUMP_HOST_HINTS: tuple[str, ...] = (
    "jump",
    "bastion",
    "pam",
    "cyberark",
    "vdi",
    "rdp_gw",
    "rdpgw",
    "mgmt",
    "management",
)
_PROXY_EGRESS_HINTS: tuple[str, ...] = (
    "proxy",
    "egress",
    "nat",
    "gateway",
    "zscaler",
    "netskope",
    "squid",
    "vpn",
)
_RMM_AUTOMATION_HINTS: tuple[str, ...] = (
    "sccm",
    "ccmexec",
    "mecm",
    "intune",
    "bigfix",
    "connectwise",
    "screenconnect",
    "datto",
    "ninjarmm",
    "ninjaone",
    "kaseya",
    "teamviewer",
    "anydesk",
    "bomgar",
    "beyondtrust",
    "pdq",
    "jamf",
    "puppet",
    "chef",
)
_BACKUP_TOOL_HINTS: tuple[str, ...] = (
    "rubrik",
    "veeam",
    "commvault",
    "cohesity",
    "acronis",
    "avamar",
    "netbackup",
    "shadowcopy",
)
_DEFAULT_TENANT_FIELD_HINTS: tuple[str, ...] = (
    "tenant",
    "customer",
    "client",
    "fi",
    "org",
    "bunit",
)
_UNMAPPED_GROUPING_FIELD_RE = re.compile(
    r"(?:^|_)(?:fi|fi_id|fi_code|tenant|tenant_id|cust|customer|client|org|site|site_code|cu|bank|inst|institution|env|region|bu|bunit|dept)(?:$|_)",
    re.IGNORECASE,
)
_SCHEDULE_TIME_TEXT_RE = re.compile(
    r"\b(?:mon|tue|wed|thu|fri|sat|sun|monday|tuesday|wednesday|thursday|friday|saturday|sunday|nightly|weekly|daily|monthly|hourly|\d{1,2}\s*(?:am|pm)|(?:[01]?\d|2[0-3]):[0-5]\d)\b",
    re.IGNORECASE,
)
_DECLARATIVE_CHAT_LEARN_RE = re.compile(
    r"\b(?:is considered|is an?\s+(?:admin|scanner|bastion|jump|service|backup|authorized|benign|approved|expected)|"
    r"runs\s+(?:on|every|nightly|weekly|daily)|belong(?:s)? to|treat\s+.+\s+as\s+(?:benign|authorized|admin|malicious|escalat)|"
    r"always\s+(?:check|verify|escalate|page|whitelist)|should\s+(?:be\s+escalated|not\s+alert)|remember\s+that|note\s+that)\b",
    re.IGNORECASE,
)
_WEEKDAY_TITLE: dict[str, str] = {
    "monday": "Monday",
    "tuesday": "Tuesday",
    "wednesday": "Wednesday",
    "thursday": "Thursday",
    "friday": "Friday",
    "saturday": "Saturday",
    "sunday": "Sunday",
}


def extract_tenant_info(
    data: Mapping[str, Any] | str | None,
    configured_fields: Sequence[str] | None = None,
) -> tuple[str, str]:
    """Return ``(field_name, value)`` for the first matching tenant key or inline mention."""
    fields = [
        str(f).strip()
        for f in (configured_fields if configured_fields is not None else _DEFAULT_TENANT_FIELD_HINTS)
        if str(f).strip()
    ]
    if not fields:
        return "", ""

    if isinstance(data, Mapping):
        lowered_map = {str(k).strip().lower(): (str(k).strip(), v) for k, v in data.items()}
        for cfg_f in fields:
            hit = lowered_map.get(cfg_f.lower())
            if hit is None:
                continue
            orig_key, raw_val = hit
            val_str = str(raw_val or "").strip()
            if val_str and val_str not in {"-", "*", "null", "None", "unknown"}:
                return cfg_f if cfg_f else orig_key, val_str[:80]
        # Recurse one level for nested raw/meta/fields objects
        for sub_k in ("raw", "metadata", "details", "fields"):
            sub_val = data.get(sub_k)
            if isinstance(sub_val, Mapping):
                f_name, f_val = extract_tenant_info(sub_val, fields)
                if f_name and f_val:
                    return f_name, f_val
        return "", ""

    text = str(data or "")
    if not text:
        return "", ""
    for cfg_f in fields:
        pat = re.compile(
            rf"(?<![A-Za-z0-9_]){re.escape(cfg_f)}(?:\s*[:=]\s*|\s+)(?:\"([^\"]+)\"|'([^']+)'|([A-Za-z0-9._-]+))",
            re.IGNORECASE,
        )
        m = pat.search(text)
        if m:
            val_str = (m.group(1) or m.group(2) or m.group(3) or "").strip(".,;:()")
            if val_str and val_str.lower() not in {"is", "are", "was", "has", "for", "and", "the", "a", "an"}:
                return cfg_f, val_str[:80]
    m_ten = _TENANT_RE.search(text)
    if m_ten:
        return "tenant", m_ten.group(0)
    return "", ""


def detect_unmapped_fields(
    field_names: Sequence[str],
    *,
    configured_fields: Sequence[str] | None = None,
    already_documented_text: str = "",
) -> dict[str, list[str]]:
    """Split observed telemetry fields into configured tenant fields vs unmapped grouping candidates."""
    cfg_list = [
        str(f).strip()
        for f in (configured_fields if configured_fields is not None else _DEFAULT_TENANT_FIELD_HINTS)
        if str(f).strip()
    ]
    cfg_by_low = {f.lower(): f for f in cfg_list}
    doc_low = already_documented_text.lower()

    matched_tenant_fields: list[str] = []
    unmapped_candidates: list[str] = []
    seen: set[str] = set()
    for raw_f in field_names:
        fname = str(raw_f or "").strip()
        if not fname or fname in {"_raw", "_time", "_indextime", "index", "sourcetype", "source", "splunk_server"}:
            continue
        low = fname.lower()
        if low in seen:
            continue
        seen.add(low)
        if low in cfg_by_low:
            matched_tenant_fields.append(cfg_by_low[low])
        elif _UNMAPPED_GROUPING_FIELD_RE.search(fname) and low not in doc_low:
            unmapped_candidates.append(fname)
    return {
        "matched_tenant_fields": matched_tenant_fields,
        "unmapped_candidates": unmapped_candidates[:12],
    }


def _format_schedule_window(days: Any = None, hours: Any = None) -> str:
    """Turn Splunk ``date_wday`` + ``date_hour`` values into readable schedule context."""
    day_list: list[str] = []
    if isinstance(days, Sequence) and not isinstance(days, (str, bytes)):
        raw_days = days
    elif days:
        raw_days = [days]
    else:
        raw_days = []
    for d in raw_days:
        ds = str(d or "").strip().lower()
        if ds in _WEEKDAY_TITLE and _WEEKDAY_TITLE[ds] not in day_list:
            day_list.append(_WEEKDAY_TITLE[ds])

    hour_nums: list[int] = []
    if isinstance(hours, Sequence) and not isinstance(hours, (str, bytes)):
        raw_hours = hours
    elif hours is not None and str(hours).strip() != "":
        raw_hours = [hours]
    else:
        raw_hours = []
    for h in raw_hours:
        try:
            hi = int(str(h).strip())
            if 0 <= hi <= 23 and hi not in hour_nums:
                hour_nums.append(hi)
        except ValueError:
            pass
    hour_nums.sort()

    if not day_list and not hour_nums:
        return ""
    parts: list[str] = []
    if 0 < len(day_list) <= 3:
        parts.append("on " + "/".join(day_list))
    elif len(day_list) >= 6:
        parts.append("daily")
    if 0 < len(hour_nums) <= 3:
        parts.append("around " + "/".join(f"{h:02d}:00" for h in hour_nums))
    elif hour_nums:
        parts.append(f"during {hour_nums[0]:02d}:00-{hour_nums[-1]:02d}:00")
    return " ".join(parts).strip()


def is_concrete_splunk_index(index_name: str | None) -> bool:
    """Return True only when ``index_name`` is a concrete non-wildcard Splunk index."""
    clean = str(index_name or "").strip()
    if not clean or "*" in clean:
        return False
    return clean.lower() not in {"all", "any", "unknown", "none", "null"}


def infer_concrete_index_from_spl(spl: str | None) -> str:
    """Extract a single concrete non-wildcard ``index=<name>`` from an SPL query, or ``''``."""
    text = str(spl or "").strip()
    if not text:
        return ""
    matches: list[str] = []
    for m in _SPL_INDEX_KV_RE.finditer(text):
        raw = (m.group(1) or m.group(2) or m.group(3) or "").strip()
        if not raw:
            continue
        if "*" in raw:
            # Any wildcard index expression in the SPL makes single-index attribution unsafe.
            return ""
        if raw.lower() not in {x.lower() for x in matches}:
            matches.append(raw)
    if len(matches) == 1 and is_concrete_splunk_index(matches[0]):
        return matches[0]
    return ""


def sanitize_knowledge_tags(
    tags: Sequence[str] | str | None,
    *,
    max_tags: int = 8,
) -> list[str]:
    """Normalize tags and strip raw SOC tool identifiers."""
    if tags is None:
        raw_items: list[str] = []
    elif isinstance(tags, str):
        raw_items = [part.strip() for part in tags.split(",")]
    else:
        raw_items = [str(part).strip() for part in tags]

    cleaned: list[str] = []
    seen: set[str] = set()
    for item in raw_items:
        norm = re.sub(r"\s+", "_", item.strip().lower()).strip("_-.,;:")
        if not norm or len(norm) < 2:
            continue
        if norm in _FORBIDDEN_TOOL_TAG_NAMES:
            continue
        if norm in seen:
            continue
        seen.add(norm)
        cleaned.append(norm[:48])
        if len(cleaned) >= max_tags:
            break
    return cleaned


def _normalize_category(category: str | None, default: str = "environment_fact") -> str:
    clean = str(category or "").strip().lower()
    if clean in _VALID_CATEGORIES:
        return clean
    if clean in {"benign_baseline", "benign", "scanner", "whitelist"}:
        return "benign_tool"
    if clean in {"sop", "runbook", "procedure"}:
        return "playbook"
    if clean in {"escalate", "escalation", "alert_rule"}:
        return "escalation_rule"
    return default


def _strip_markdown_to_sentences(raw_markdown: str) -> list[str]:
    """Extract clean human-readable content lines from Markdown, skipping section headers."""
    text = _THINK_BLOCK_RE.sub("", str(raw_markdown or "")).strip()
    text = _CORROBORATED_VIA_RE.sub("", text).strip()
    if not text:
        return []

    in_code = False
    sentences: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("```"):
            in_code = not in_code
            continue
        if in_code or not line or _HRULE_RE.match(line):
            continue

        is_heading = bool(_MD_HEADING_PREFIX_RE.match(line))
        clean = _MD_HEADING_PREFIX_RE.sub("", line)
        clean = _MD_LIST_PREFIX_RE.sub("", clean)
        clean = _MD_DECORATION_RE.sub("", clean).strip()
        clean = _CORROBORATED_VIA_RE.sub("", clean).strip()
        if not clean:
            continue

        # Skip standalone label-only headings such as "## Executive Summary" or "**Verdict:**".
        bare = clean.rstrip(":").strip().lower()
        if bare in _GENERIC_HEADINGS:
            continue
        if is_heading and len(clean.split()) <= 4 and ":" not in clean and "." not in clean:
            continue

        sentences.append(clean)
    return sentences


def _extract_llm_json_object(raw_text: str) -> dict[str, Any] | None:
    """Parse the first JSON object returned by an LLM (handling code fences and <think>)."""
    cleaned = _THINK_BLOCK_RE.sub("", str(raw_text or "")).strip()
    if not cleaned:
        return None
    candidates: list[str] = []
    for m in _CODE_FENCE_RE.finditer(cleaned):
        candidates.append(m.group(1).strip())
    candidates.append(cleaned)
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        candidates.append(cleaned[start : end + 1])

    for cand in candidates:
        if not cand.startswith("{"):
            continue
        try:
            parsed = json.loads(cand)
        except ValueError:
            continue
        if isinstance(parsed, dict):
            return parsed
    return None


def _call_llm_json(
    *,
    system_prompt: str,
    user_prompt: str,
    llm_client: Any = None,
    llm_client_factory: Callable[[], Any] | None = None,
    provider: str | None = None,
    model: str | None = None,
) -> tuple[dict[str, Any] | None, str, str]:
    """Invoke an LLM client for structured JSON distillation, returning ``(parsed, provider, model)``."""
    client = llm_client
    owns_client = False
    if client is None and callable(llm_client_factory):
        try:
            client = llm_client_factory()
            owns_client = True
        except Exception as exc:
            logger.debug("Knowledge AI client factory failed: %s", exc)
            return None, str(provider or ""), str(model or "")
    if client is None:
        return None, str(provider or ""), str(model or "")

    # Never reuse an active stateful Copilot session that already holds conversation state.
    if getattr(client, "is_copilot_provider", False) and not owns_client:
        return None, str(getattr(client, "provider", provider or "")), str(
            getattr(client, "model", model or "")
        )

    eff_provider = str(getattr(client, "provider", provider or "") or "")
    eff_model = str(getattr(client, "model", model or "") or "")
    try:
        resp = client.chat(
            [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            model=model or None,
        )
        raw_content = str(resp.get("content") or "") if isinstance(resp, Mapping) else str(resp or "")
        if raw_content.strip().lower() in _GENERIC_MOCK_TEXTS:
            return None, eff_provider, eff_model
        parsed = _extract_llm_json_object(raw_content)
        return parsed, eff_provider, eff_model
    except Exception as exc:
        logger.debug("Knowledge AI LLM call skipped/failed: %s", exc)
        return None, eff_provider, eff_model
    finally:
        if owns_client and hasattr(client, "close"):
            try:
                client.close()
            except Exception:
                pass


def _infer_entities_and_domain_tags(text: str) -> tuple[list[str], list[str]]:
    """Extract clean human entities (hosts, IPs, accounts, tenants) and domain tags."""
    blob = str(text or "")
    low = blob.lower()
    entities: list[str] = []
    for regex in (_TENANT_RE, _HOST_RE, _SVC_OR_ADMIN_RE, _IP_RE):
        for m in regex.finditer(blob):
            val = m.group(0).strip()
            if val and val not in entities:
                entities.append(val)

    tags: list[str] = []
    if any(h in low for h in _SCANNER_HINTS):
        tags.append("vulnerability_scanner")
    if any(h in low for h in _ADMIN_HINTS):
        tags.append("admin_account")
    if any(h in low for h in _SERVICE_ACCOUNT_HINTS):
        tags.append("service_account")
    if any(h in low for h in _JUMP_HOST_HINTS):
        tags.append("jump_host")
    if any(h in low for h in _PROXY_EGRESS_HINTS):
        tags.append("proxy_egress")
    if "powershell" in low:
        tags.append("powershell")
    if "splunk" in low or "index=" in low or "sourcetype=" in low:
        tags.append("splunk")
    if "sentinelone" in low or "deep visibility" in low:
        tags.append("sentinelone")
    if "recorded future" in low:
        tags.append("recorded_future")
    if any(w in low for w in ("benign", "authorized", "expected", "false positive", "approved")):
        tags.append("benign_baseline")
    if any(w in low for w in ("malicious", "true positive", "escalate", "compromise", "page ir")):
        tags.append("escalation")

    for ent in entities[:4]:
        tags.append(ent.lower())
    return entities, sanitize_knowledge_tags(tags, max_tags=6)


def _infer_category_from_text(text: str, disposition: str = "") -> str:
    low = f"{disposition} {text}".lower()
    disp = disposition.strip().lower()
    if disp in {"bad", "malicious", "escalate", "true_positive"}:
        return "escalation_rule"
    if disp in {"good", "benign", "expected", "false_positive"}:
        if any(
            t in low
            for t in (
                *_SCANNER_HINTS,
                *_SERVICE_ACCOUNT_HINTS,
                *_ADMIN_HINTS,
                *_JUMP_HOST_HINTS,
                "tool",
                "backup",
                "agent",
                "script",
                "job",
            )
        ):
            return "benign_tool"
        if any(h in low for h in (*_PROXY_EGRESS_HINTS, "subnet", "vlan", "index=", "sourcetype=")):
            return "environment_fact"
        return "benign_tool"
    if disp in {"playbook", "sop", "runbook"}:
        return "playbook"
    if disp in {"fact", "environment", "environment_fact", "splunk"}:
        return "environment_fact"
    if any(
        k in low
        for k in (
            "always page",
            "escalate immediately",
            "true positive",
            "malicious",
            "forbidden",
            "should never run",
        )
    ):
        return "escalation_rule"
    if any(
        k in low
        for k in (
            "when closing",
            "verify parent",
            "before marking",
            "triage step",
            "runbook",
            "playbook",
            "check first",
        )
    ):
        return "playbook"
    if any(
        k in low
        for k in (
            "authorized",
            "verified benign",
            "expected",
            "scheduled scanner",
            "backup",
            "benign",
            "false positive",
        )
    ):
        if any(h in low for h in _PROXY_EGRESS_HINTS) and "scanner" not in low:
            return "environment_fact"
        return "benign_tool"
    if any(k in low for k in ("index=", "sourcetype=", "proxy gateway", "subnet", "cidr", "crown jewel")):
        return "environment_fact"
    return "takeaway"


def _build_human_title(
    *,
    summary_text: str,
    category: str,
    entities: Sequence[str],
    disposition: str = "",
) -> str:
    """Create a concise, human-readable title without UUIDs or tool names."""
    low = summary_text.lower()
    tenant = next((e for e in entities if e.startswith("TENANT_")), "")
    non_tenant = [e for e in entities if not e.startswith("TENANT_")]
    primary_ent = non_tenant[0] if non_tenant else ""

    role = ""
    if any(h in low for h in _SCANNER_HINTS):
        role = "Authorized Vulnerability Scanner" if "benign" in low or "authorized" in low or disposition == "good" else "Vulnerability Scanner Activity"
    elif any(h in low for h in _JUMP_HOST_HINTS):
        role = "Authorized Jump Host" if "benign" in low or "authorized" in low or disposition == "good" else "Jump Host Activity"
    elif any(h in low for h in _SERVICE_ACCOUNT_HINTS):
        role = "Service Account Baseline" if disposition != "bad" else "Suspicious Service Account Rule"
    elif any(h in low for h in _ADMIN_HINTS):
        role = "Admin Account Escalation Rule" if category == "escalation_rule" else "Admin Account Baseline"
    elif any(h in low for h in _PROXY_EGRESS_HINTS):
        role = "Outbound Proxy Gateway"
    elif "powershell" in low and category == "playbook":
        role = "PowerShell Triage Verification SOP"

    if role:
        parts = [role]
        if primary_ent and primary_ent.lower() not in role.lower():
            parts.append(primary_ent)
        if tenant:
            parts.append(f"({tenant})")
        return " ".join(parts)[:110]

    # Fall back to first informative clause (clean prose, no markdown).
    first = _SENTENCE_SPLIT_RE.split(summary_text.strip())[0].strip()
    words = [w for w in re.split(r"\s+", first) if w]
    if words:
        snippet = " ".join(words[:10]).rstrip(".,;:")
        if tenant and tenant.lower() not in snippet.lower():
            snippet = f"{tenant}: {snippet}"
        return snippet[:110]
    return "SOC Operational Knowledge"


def synthesize_takeaway_lesson(
    *,
    event_key: str,
    answer_markdown: str,
    event_context: str = "",
    observations: Sequence[str] = (),
    llm_client: Any = None,
    llm_client_factory: Callable[[], Any] | None = None,
    provider: str | None = None,
    model: str | None = None,
) -> dict[str, Any] | None:
    """Distill a completed SOC investigation into human-readable institutional knowledge.

    Returns ``None`` when the investigation produced no durable/reusable SOC knowledge
    (e.g., heading-only text or empty observations), or returns a dictionary with
    ``title``, ``content``, ``category``, ``tags``, ``confidence``, ``fingerprint_key``,
    and ``ai_generated``.
    """
    clean_answer = str(answer_markdown or "").strip()
    if not clean_answer:
        return None
    if clean_answer.lower() in _GENERIC_MOCK_TEXTS and not event_context.strip():
        return None

    guard = PromptAndSecretGuard()
    safe_answer = str(guard.redact_text(clean_answer))
    safe_context = str(guard.redact_text(str(event_context or "")[:2500]))
    safe_obs = "\n".join(str(guard.redact_text(str(o)[:350])) for o in observations[:8])

    # 1. AI-first distillation when an LLM client or factory is available.
    if llm_client is not None or llm_client_factory is not None:
        sys_prompt = (
            "You are a Senior SOC Knowledge Engineer distilling durable institutional knowledge "
            "from a completed security investigation.\n"
            "Rules:\n"
            "1. Save ONLY reusable knowledge that helps future SOC triage: vulnerability scanners, "
            "admin/service account baselines, jump hosts, approved tools, crown jewels, Splunk "
            "index->sourcetype mappings, false-positive rationale, or triage playbooks.\n"
            "2. NEVER mention which SOCLens tools or APIs were invoked (NEVER write 'Corroborated via' "
            "or tool identifiers like splunk_search, local_search_soc_knowledge, s1_list_agents).\n"
            "3. NEVER copy markdown headings like 'Executive Summary' or opaque alert UUIDs into title or body.\n"
            "4. Output ONLY valid JSON: "
            '{"should_save": true, "category": "environment_fact|playbook|escalation_rule|benign_tool|watchlist|takeaway", '
            '"title": "Concise human-readable title (4-10 words)", '
            '"content": "2-4 clear human-readable sentences explaining what was learned and how future analysts should verify or handle similar alerts.", '
            '"tags": ["3-6 lowercase domain tags without tool names"], "confidence": 0.85}'
        )
        usr_prompt = (
            f"Event Reference: {event_key}\n"
            f"Event Context:\n{safe_context or '(none)'}\n\n"
            f"Investigation Report:\n{safe_answer[:3500]}\n\n"
            f"Telemetry Observations:\n{safe_obs or '(none)'}"
        )
        parsed, used_prov, used_mod = _call_llm_json(
            system_prompt=sys_prompt,
            user_prompt=usr_prompt,
            llm_client=llm_client,
            llm_client_factory=llm_client_factory,
            provider=provider,
            model=model,
        )
        if isinstance(parsed, dict):
            if parsed.get("should_save") is False:
                return None
            ai_title = str(parsed.get("title") or "").strip()
            ai_content = _CORROBORATED_VIA_RE.sub("", str(parsed.get("content") or "")).strip()
            if ai_title and ai_content and ai_title.lower() not in _GENERIC_HEADINGS:
                ai_cat = _normalize_category(parsed.get("category"), default="takeaway")
                ai_tags = sanitize_knowledge_tags(parsed.get("tags"))
                if not ai_tags:
                    _, ai_tags = _infer_entities_and_domain_tags(f"{ai_title}\n{ai_content}")
                try:
                    conf = max(0.5, min(1.0, float(parsed.get("confidence", 0.85))))
                except (TypeError, ValueError):
                    conf = 0.85
                fp_key = hashlib.sha256(
                    f"{ai_cat}:{ai_title.lower()}:{ai_content[:120].lower()}".encode()
                ).hexdigest()[:24]
                return {
                    "title": ai_title[:120],
                    "content": ai_content[:1200],
                    "category": ai_cat,
                    "tags": ai_tags or [ai_cat],
                    "confidence": conf,
                    "fingerprint_key": fp_key,
                    "ai_generated": True,
                    "provider": used_prov,
                    "model": used_mod,
                }

    # 2. Structured human-readable synthesis fallback (never saves headings or tool-call stubs).
    sentences = _strip_markdown_to_sentences(safe_answer)
    if not sentences:
        return None

    # Filter out generic mock/stub lines when no meaningful substance exists.
    meaningful = [
        s
        for s in sentences
        if s.lower() not in _GENERIC_MOCK_TEXTS and len(s.split()) >= 3
    ]
    if not meaningful:
        return None

    body = " ".join(meaningful[:4]).strip()
    if len(body) > 900:
        body = body[:897].rstrip() + "..."

    combined = f"{body}\n{safe_context}"
    entities, domain_tags = _infer_entities_and_domain_tags(combined)
    category = _infer_category_from_text(combined)
    title = _build_human_title(
        summary_text=body,
        category=category,
        entities=entities,
    )
    if not domain_tags:
        domain_tags = [category]

    fp_key = hashlib.sha256(
        f"{category}:{title.lower()}:{body[:120].lower()}".encode()
    ).hexdigest()[:24]
    return {
        "title": title,
        "content": body,
        "category": category,
        "tags": domain_tags,
        "confidence": 0.82,
        "fingerprint_key": fp_key,
        "ai_generated": False,
        "provider": str(provider or ""),
        "model": str(model or ""),
    }


def draft_lesson_with_ai(
    *,
    note: str,
    disposition: str = "",
    context: str = "",
    category_hint: str = "",
    refinement: str = "",
    previous_draft: Mapping[str, Any] | None = None,
    llm_client: Any = None,
    llm_client_factory: Callable[[], Any] | None = None,
    provider: str | None = None,
    model: str | None = None,
) -> dict[str, Any]:
    """Generate an AI-authored title, category, tags, and human-readable knowledge body.

    Analysts simply tell the AI what is good/benign or bad/risky (plus optional refinement).
    Secrets are redacted before leaving the local process, and the generated draft is scanned
    with ``PromptAndSecretGuard`` before returning for analyst confirmation or adjustment.
    """
    raw_note = str(note or "").strip()
    if not raw_note and not (previous_draft and str(previous_draft.get("content") or "").strip()):
        raise ValueError("Describe what is good, bad, or important to learn first.")

    guard = PromptAndSecretGuard()
    combined_input = "\n".join(
        p
        for p in (
            raw_note,
            str(context or "").strip(),
            str(refinement or "").strip(),
            str((previous_draft or {}).get("title") or "").strip(),
            str((previous_draft or {}).get("content") or "").strip(),
        )
        if p
    )
    input_guard = guard.scan_candidate(combined_input)
    if not input_guard.allowed:
        raise ValueError("; ".join(input_guard.blocked_reasons))

    safe_note = str(guard.redact_text(raw_note))
    safe_ctx = str(guard.redact_text(str(context or "").strip()[:2500]))
    safe_ref = str(guard.redact_text(str(refinement or "").strip()[:600]))
    norm_disp = str(disposition or "").strip().lower()

    disp_label = {
        "good": "GOOD / BENIGN / EXPECTED BASELINE (should usually be treated as authorized/benign when verified under the stated conditions)",
        "bad": "BAD / MALICIOUS / ESCALATE (high-risk pattern or violation that analysts/AI should escalate immediately)",
        "fact": "ENVIRONMENT / INFRASTRUCTURE FACT (telemetry mapping, Splunk index/sourcetype, asset role, or network zone)",
        "playbook": "PLAYBOOK / TRIAGE PROCEDURE (repeatable analyst/AI verification steps)",
    }.get(norm_disp, "UNSPECIFIED (infer from analyst note)")

    prev_block = ""
    if isinstance(previous_draft, Mapping) and previous_draft.get("content"):
        prev_block = (
            f"\nPrevious Draft:\n"
            f"- Title: {guard.redact_text(str(previous_draft.get('title') or ''))}\n"
            f"- Category: {previous_draft.get('category') or ''}\n"
            f"- Tags: {previous_draft.get('tags') or []}\n"
            f"- Body: {guard.redact_text(str(previous_draft.get('content') or ''))}\n"
        )

    sys_prompt = (
        "You are a Senior SOC Knowledge Engineer helping an analyst build institutional SOC memory.\n"
        "The analyst is telling you what is good, bad, or important in plain language. Your job is to:\n"
        "1. Write a clear, concise, human-readable Title (4-10 words).\n"
        "2. Choose the single best Category from: environment_fact, benign_tool, escalation_rule, playbook, watchlist, takeaway.\n"
        "3. Generate 3-6 crisp lowercase Tags (entity type, tool/platform, tenant, role like scanner/admin_account/service_account/jump_host/splunk_index, and benign/escalate). NEVER use SOCLens internal tool names.\n"
        "4. Write a clear, human-readable Knowledge Body (2-4 sentences) stating what the pattern/entity is, whether it is benign/expected or malicious/escalate, exact scope/conditions, and what future SOC analysts and AI should check before acting.\n"
        "5. Respond ONLY with valid JSON: "
        '{"title": "...", "category": "...", "tags": ["..."], "content": "..."}'
    )
    usr_prompt = (
        f"Analyst Disposition: {disp_label}\n"
        f"Requested Category Hint: {category_hint or 'auto'}\n"
        f"Analyst Note:\n{safe_note or '(see previous draft)'}\n"
        f"{f'Attached Context:{chr(10)}{safe_ctx}{chr(10)}' if safe_ctx else ''}"
        f"{prev_block}"
        f"{f'Analyst Refinement Request: {safe_ref}' if safe_ref else ''}"
    )

    parsed, used_prov, used_mod = _call_llm_json(
        system_prompt=sys_prompt,
        user_prompt=usr_prompt,
        llm_client=llm_client,
        llm_client_factory=llm_client_factory,
        provider=provider,
        model=model,
    )

    used_ai = False
    if isinstance(parsed, dict) and str(parsed.get("content") or "").strip():
        used_ai = True
        title = str(parsed.get("title") or "").strip()[:120]
        content = _CORROBORATED_VIA_RE.sub("", str(parsed.get("content") or "")).strip()[:1500]
        category = _normalize_category(
            parsed.get("category") or category_hint,
            default=_infer_category_from_text(f"{safe_note}\n{content}", norm_disp),
        )
        tags = sanitize_knowledge_tags(parsed.get("tags"), max_tags=8)
        if not title:
            entities, _ = _infer_entities_and_domain_tags(f"{safe_note}\n{content}")
            title = _build_human_title(
                summary_text=content,
                category=category,
                entities=entities,
                disposition=norm_disp,
            )
        if not tags:
            _, tags = _infer_entities_and_domain_tags(f"{title}\n{content}")
    else:
        # Clean deterministic AI-style synthesis when offline or no LLM configured.
        base_text = safe_note or str((previous_draft or {}).get("content") or "")
        if safe_ref:
            base_text = f"{base_text} ({safe_ref})"
        combined = f"{base_text}\n{safe_ctx}".strip()
        entities, tags = _infer_entities_and_domain_tags(combined)
        category = _normalize_category(
            category_hint,
            default=_infer_category_from_text(combined, norm_disp),
        )
        title = _build_human_title(
            summary_text=base_text,
            category=category,
            entities=entities,
            disposition=norm_disp,
        )
        guidance = {
            "good": "Treat matching activity within this scope as expected/authorized baseline after confirming scope and time window; escalate only if anomalous parameters or unauthorized targets appear.",
            "bad": "Treat matching activity as high-risk / unauthorized and escalate promptly with supporting endpoint and Splunk telemetry.",
            "playbook": "Follow these verification checks before finalizing triage or closing related findings.",
            "fact": "Use this environment mapping to scope Splunk searches and triage context accurately.",
        }.get(norm_disp)
        if not guidance:
            if category == "benign_tool":
                guidance = "Verify host, account, and schedule match before marking Benign Positive."
            elif category == "escalation_rule":
                guidance = "Escalate immediately when this condition is observed unless explicitly authorized by an approved change ticket."
            else:
                guidance = "Reference this verified institutional context during alert triage and SPL hunting."
        clean_base = base_text.rstrip(".")
        content = f"{clean_base}. {guidance}"
        if not tags:
            tags = sanitize_knowledge_tags([category, norm_disp] if norm_disp else [category])

    draft_guard = guard.scan_candidate(f"{title}\n{content}")
    if not draft_guard.allowed:
        raise ValueError("; ".join(draft_guard.blocked_reasons))

    clean_title = str(guard.redact_text(title)).strip()
    clean_content = str(guard.redact_text(content)).strip()
    clean_tags = sanitize_knowledge_tags(
        [str(guard.redact_text(t)) for t in tags],
        max_tags=8,
    ) or [category]

    return {
        "draft": {
            "title": clean_title,
            "category": category,
            "tags": clean_tags,
            "content": clean_content,
            "disposition": norm_disp or ("good" if category == "benign_tool" else ("bad" if category == "escalation_rule" else "fact")),
            "confidence": 1.0,
            "ai_generated": used_ai,
            "provider": used_prov,
            "model": used_mod,
        },
        "guard": {
            "allowed": draft_guard.allowed,
            "blocked_reasons": list(draft_guard.blocked_reasons),
            "findings": list(draft_guard.findings),
            "redacted_content": draft_guard.redacted_content,
        },
    }


def _classify_asset_role(row: Mapping[str, Any]) -> tuple[str, str] | None:
    """Classify an ES asset, host, or application record into a SOC operational role."""
    blob = " ".join(
        str(row.get(k) or "")
        for k in (
            "nt_host",
            "dns",
            "ip",
            "category",
            "pci_domain",
            "owner",
            "bunit",
            "city",
            "notes",
            "name",
            "applicationName",
            "publisher",
        )
    ).lower()
    if any(h in blob for h in _SCANNER_HINTS):
        return "scanner", "Vulnerability Scanner"
    if any(h in blob for h in _BACKUP_TOOL_HINTS):
        return "backup_tool", "Backup & Recovery Infrastructure"
    if any(h in blob for h in _RMM_AUTOMATION_HINTS):
        return "rmm_automation", "RMM / IT Management Tooling"
    if any(h in blob for h in _JUMP_HOST_HINTS):
        return "jump_host", "Jump Host / Bastion"
    if any(h in blob for h in _PROXY_EGRESS_HINTS):
        return "proxy_egress", "Proxy / NAT / VPN Gateway"
    prio = str(row.get("priority") or "").strip().lower()
    if prio in {"critical", "high"} or any(
        h in blob for h in ("domain controller", "crown_jewel", "vault", "pci", "database", "dc-")
    ):
        return "crown_jewel", "Critical / Crown-Jewel Asset"
    return None


def _classify_identity_role(row: Mapping[str, Any]) -> tuple[str, str] | None:
    """Classify an ES identity or Splunk user into admin vs service account roles."""
    ident = str(
        row.get("identity") or row.get("username") or row.get("email") or row.get("nick") or ""
    ).strip()
    roles_val = row.get("roles")
    roles_blob = " ".join(str(r) for r in roles_val) if isinstance(roles_val, Sequence) and not isinstance(roles_val, (str, bytes)) else str(roles_val or "")
    blob = " ".join(
        [
            ident,
            str(row.get("category") or ""),
            str(row.get("bunit") or ""),
            str(row.get("priority") or ""),
            str(row.get("realname") or ""),
            roles_blob,
        ]
    ).lower()
    if any(h in blob for h in _SERVICE_ACCOUNT_HINTS) or ident.endswith("$"):
        return "service_account", "Service / Automation Account"
    if any(h in blob for h in _ADMIN_HINTS) or str(row.get("priority") or "").strip().lower() == "critical":
        return "admin_account", "Privileged / Admin Account"
    return None


def synthesize_chat_turn_lesson(
    *,
    user_prompt: str,
    answer_markdown: str,
    history: Sequence[Mapping[str, Any]] | None = None,
    attached_context: str = "",
    tenant_fields: Sequence[str] | None = None,
    llm_client: Any = None,
    llm_client_factory: Callable[[], Any] | None = None,
    provider: str | None = None,
    model: str | None = None,
) -> dict[str, Any] | None:
    """Optimistically extract reusable SOC institutional knowledge from a chat turn (even with 0 tools)."""
    raw_user = str(user_prompt or "").strip()
    raw_answer = str(answer_markdown or "").strip()
    if not raw_user or len(raw_user) < 12 or raw_user.startswith("/"):
        return None
    if raw_user.lower() in _GENERIC_MOCK_TEXTS or raw_answer.lower() in _GENERIC_MOCK_TEXTS:
        return None

    guard = PromptAndSecretGuard()
    combined_input = f"{raw_user}\n{raw_answer}\n{attached_context[:1000]}"
    if not guard.scan_candidate(combined_input).allowed:
        return None

    t_field, t_val = extract_tenant_info(combined_input, tenant_fields)
    low_u = raw_user.lower()
    low_all = combined_input.lower()
    has_role_or_fp_signal = any(
        h in low_all
        for h in (
            *_SCANNER_HINTS,
            *_RMM_AUTOMATION_HINTS,
            *_BACKUP_TOOL_HINTS,
            *_JUMP_HOST_HINTS,
            *_PROXY_EGRESS_HINTS,
            *_SERVICE_ACCOUNT_HINTS,
            "admin",
            "domain admin",
            "service account",
            "false positive",
            "benign",
            "authorized",
            "approved",
            "escalate",
            "maintenance window",
        )
    )
    has_schedule = bool(_SCHEDULE_TIME_TEXT_RE.search(combined_input))
    has_declarative = bool(_DECLARATIVE_CHAT_LEARN_RE.search(raw_user))
    has_tenant = bool(t_field and t_val)

    # Gate casual Q&A or generic lookups with no institutional assertion/discovery.
    if not (has_declarative or (has_tenant and (has_role_or_fp_signal or has_schedule)) or (has_role_or_fp_signal and has_schedule)):
        return None

    safe_user = str(guard.redact_text(raw_user))[:1200]
    safe_answer = str(guard.redact_text(raw_answer))[:2000]
    safe_ctx = str(guard.redact_text(attached_context))[:1000]

    if llm_client is not None or llm_client_factory is not None:
        hist_snip = ""
        if history:
            parts = [
                f"{str(m.get('role') or 'user')}: {str(guard.redact_text(str(m.get('content') or '')))[:240]}"
                for m in list(history)[-4:]
                if isinstance(m, Mapping) and m.get("content")
            ]
            if parts:
                hist_snip = "Recent Context:\n" + "\n".join(parts) + "\n\n"
        tenant_note = f"{t_field}={t_val}" if t_field and t_val else "none detected"
        sys_prompt = (
            "You are a SOC Institutional Knowledge Extractor watching an analyst chat turn.\n"
            "Extract durable institutional knowledge ONLY if the turn reveals or confirms a real SOC fact "
            "(such as which account is an admin at a tenant like tenant=ACME / cust_id=1042, a recurring scanner/backup/RMM schedule, "
            "an authorized tool baseline, or a false-positive / escalation rule).\n"
            "If the turn is purely a temporary question with no settled fact or baseline, return {\"should_save\": false}.\n"
            "NEVER cite internal tool names or index=*. Include tenant identifiers cleanly.\n"
            'Respond ONLY with JSON: {"should_save": true|false, "title": "...", '
            '"category": "environment_fact|benign_tool|escalation_rule|playbook|takeaway", '
            '"tags": ["..."], "content": "...", "confidence": 0.85}'
        )
        usr_prompt = (
            f"Detected Tenant Key: {tenant_note}\n"
            f"{hist_snip}"
            f"Analyst Message:\n{safe_user}\n\n"
            f"Assistant Reply:\n{safe_answer}\n\n"
            f"Attached Context:\n{safe_ctx or '(none)'}"
        )
        parsed, used_prov, used_mod = _call_llm_json(
            system_prompt=sys_prompt,
            user_prompt=usr_prompt,
            llm_client=llm_client,
            llm_client_factory=llm_client_factory,
            provider=provider,
            model=model,
        )
        if isinstance(parsed, dict):
            if parsed.get("should_save") is False:
                return None
            ai_title = str(parsed.get("title") or "").strip()
            ai_content = _CORROBORATED_VIA_RE.sub("", str(parsed.get("content") or "")).strip()
            if ai_title and ai_content and ai_title.lower() not in _GENERIC_HEADINGS:
                ai_cat = _normalize_category(parsed.get("category"), default="environment_fact")
                extra_tags = [t_field.lower(), f"{t_field.lower()}_{t_val.lower()}"] if (t_field and t_val) else []
                ai_tags = sanitize_knowledge_tags([*(parsed.get("tags") or []), *extra_tags])
                try:
                    conf = max(0.65, min(0.98, float(parsed.get("confidence", 0.84))))
                except (TypeError, ValueError):
                    conf = 0.84
                fp_key = hashlib.sha256(f"chat:{ai_cat}:{ai_title.lower()}:{t_val.lower()}".encode()).hexdigest()[:24]
                return {
                    "title": ai_title[:120],
                    "content": ai_content[:1200],
                    "category": ai_cat,
                    "tags": ai_tags or [ai_cat],
                    "confidence": conf,
                    "fingerprint_key": fp_key,
                    "ai_generated": True,
                    "provider": used_prov,
                    "model": used_mod,
                }

    # Structured heuristic fallback only when the analyst clearly asserted a baseline/role/schedule fact
    # (never save bare questions like "Is user X an admin?").
    if raw_user.endswith("?") and not has_declarative:
        return None

    clean_fact = re.sub(r"^(?:by the way|btw|fyi|remember(?: that)?|note(?: that)?)[,:]?\s+", "", safe_user, flags=re.IGNORECASE).strip()
    if len(clean_fact) < 12:
        return None
    entities, d_tags = _infer_entities_and_domain_tags(f"{clean_fact}\n{t_field}={t_val}")
    if t_field and t_val:
        d_tags = sanitize_knowledge_tags([*d_tags, t_field.lower(), t_val.lower(), f"{t_field.lower()}_{t_val.lower()}"])
    category = _infer_category_from_text(clean_fact)
    if "admin" in low_u and category == "environment_fact":
        category = "environment_fact"
    title = _build_human_title(summary_text=clean_fact, category=category, entities=entities)
    if t_field and t_val and t_val.lower() not in title.lower():
        title = f"{t_field} {t_val}: {title}"[:95]
    fp_key = hashlib.sha256(f"chat:{category}:{title.lower()}".encode()).hexdigest()[:24]
    return {
        "title": title,
        "content": clean_fact.rstrip(".") + ". Learned from analyst conversation; verify scope/tenant conditions during future triage.",
        "category": category,
        "tags": d_tags or [category],
        "confidence": 0.82,
        "fingerprint_key": fp_key,
        "ai_generated": False,
        "provider": str(provider or ""),
        "model": str(model or ""),
    }


class SplunkEnvironmentScanner:
    """Strictly read-only scanner mapping Splunk, ES, S1, and ticket baselines & SOC roles."""

    def __init__(self, learning_manager: SOCLearningManager) -> None:
        self._lm = learning_manager
        self._lock = threading.RLock()
        self._last_report: dict[str, Any] = {
            "status": "idle",
            "last_scan_at": 0.0,
            "instances_scanned": 0,
            "indexes_discovered": 0,
            "sourcetypes_mapped": 0,
            "entities_profiled": 0,
            "entries_saved": 0,
            "index_sourcetype_map": {},
            "discovered_entities": [],
            "discovered_tenants": [],
            "unmapped_data": [],
            "s1_summary": {},
            "ticket_fp_summary": {},
            "errors": [],
        }

    def get_last_report(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._last_report)

    @staticmethod
    def _unpack_client(item: Any) -> tuple[str, str, Any]:
        if isinstance(item, tuple) and len(item) >= 3:
            return str(item[0] or "default"), str(item[1] or item[0] or "default"), item[2]
        if isinstance(item, tuple) and len(item) == 2:
            return str(item[0] or "default"), str(item[0] or "default"), item[1]
        return "default", str(getattr(item, "host", None) or "default"), item

    def scan(
        self,
        *,
        splunk_clients: Sequence[tuple[str, str, Any]] = (),
        splunk_es_clients: Sequence[tuple[str, str, Any]] = (),
        s1_clients: Sequence[tuple[str, str, Any]] = (),
        llm_client: Any = None,
        llm_client_factory: Callable[[], Any] | None = None,
        earliest: str = "-7d",
        max_indexes: int = 25,
        sample_fields: bool = True,
        learning_mode: str | None = None,
        actor: str = "env_auto_discovery",
        tenant_fields: Sequence[str] | None = None,
        storage: Any = None,
        include_splunk: bool = True,
        include_s1: bool = True,
        include_tickets: bool = True,
    ) -> dict[str, Any]:
        """Scan enabled Splunk/ES/S1/ticket sources and persist human-readable SOC knowledge."""
        started_at = time.time()
        guard = PromptAndSecretGuard()
        eff_mode = learning_mode or self._lm.get_learning_mode()
        cfg_tenant_fields = [
            str(f).strip()
            for f in (tenant_fields if tenant_fields is not None else _DEFAULT_TENANT_FIELD_HINTS)
            if str(f).strip()
        ]

        with self._lock:
            self._last_report["status"] = "running"

        index_sourcetype_map: dict[str, dict[str, Any]] = {}
        discovered_entities: list[dict[str, Any]] = []
        discovered_tenants: dict[str, dict[str, Any]] = {}
        unmapped_data: list[dict[str, Any]] = []
        s1_summary: dict[str, Any] = {}
        ticket_fp_summary: dict[str, Any] = {}
        errors: list[str] = []
        saved_entries: list[dict[str, Any]] = []
        seen_entity_keys: set[str] = set()

        def _record_tenant(field_name: str, val: str, source_hint: str) -> None:
            clean_v = str(guard.redact_text(val)).strip()
            clean_f = str(field_name or "tenant").strip()
            if not clean_v or clean_v in {"-", "*"}:
                return
            key = f"{clean_f.lower()}:{clean_v.lower()}"
            rec = discovered_tenants.setdefault(
                key,
                {"field": clean_f, "value": clean_v, "sources": []},
            )
            if source_hint and source_hint not in rec["sources"]:
                rec["sources"].append(source_hint)

        def _add_entity(
            role: str,
            role_label: str,
            name: str,
            summary: str,
            confidence: float,
            tags: list[str],
            *,
            tenant_field: str = "",
            tenant_value: str = "",
            schedule_hint: str = "",
        ) -> None:
            clean_name = str(guard.redact_text(name)).strip()
            if not clean_name:
                return
            t_v = str(guard.redact_text(tenant_value)).strip()
            t_f = str(tenant_field or "").strip()
            if t_f and t_v:
                _record_tenant(t_f, t_v, f"{role}:{clean_name}")
            ekey = f"{role}:{t_v.lower()}:{clean_name.lower()}"
            if ekey in seen_entity_keys:
                return
            seen_entity_keys.add(ekey)
            extra_tags = [t_f.lower(), t_v.lower(), f"{t_f.lower()}_{t_v.lower()}"] if (t_f and t_v) else []
            discovered_entities.append(
                {
                    "role": role,
                    "role_label": role_label,
                    "name": clean_name,
                    "summary": str(guard.redact_text(summary)).strip(),
                    "confidence": float(confidence),
                    "tenant_field": t_f,
                    "tenant_value": t_v,
                    "schedule_hint": schedule_hint,
                    "tags": sanitize_knowledge_tags([role, *extra_tags, *tags]),
                }
            )

        existing_entries = self._lm.list_entries(limit=300)
        documented_blob = "\n".join(f"{e.title} {e.content}" for e in existing_entries)

        # ------------------------------------------------------------------
        # Phase 1: Index-first -> Sourcetypes -> Tenant Fields & FP Probes
        # ------------------------------------------------------------------
        instances_scanned = 0
        if include_splunk:
            for raw_sp in splunk_clients:
                inst_id, inst_label, sp_client = self._unpack_client(raw_sp)
                if sp_client is None:
                    continue
                instances_scanned += 1
                try:
                    discover_fn = getattr(sp_client, "discover_index_sourcetype_map", None)
                    if callable(discover_fn):
                        res = discover_fn(
                            include_internal=False,
                            earliest=earliest,
                            max_indexes=max_indexes,
                            sourcetypes_per_index=30,
                            sample_fields=sample_fields,
                            timeout=25,
                        )
                    else:
                        raw_idxs = sp_client.list_indexes() if hasattr(sp_client, "list_indexes") else []
                        res = {"indexes": raw_idxs, "index_sourcetype_map": {}, "errors": []}

                    for err in res.get("errors") or []:
                        errors.append(f"[{inst_label}] {err}")

                    idx_meta_by_name: dict[str, Mapping[str, Any]] = {}
                    for idx_row in res.get("indexes") or []:
                        if isinstance(idx_row, Mapping):
                            nm = str(idx_row.get("name") or idx_row.get("title") or "").strip()
                            if is_concrete_splunk_index(nm):
                                idx_meta_by_name[nm] = idx_row

                    raw_map = res.get("index_sourcetype_map") or {}
                    idx_detected_tf: dict[str, str] = {}
                    for idx_name, idx_meta in idx_meta_by_name.items():
                        st_rows = raw_map.get(idx_name) or []
                        all_fields: list[str] = []
                        for st_row in st_rows:
                            if isinstance(st_row, Mapping):
                                for fld in st_row.get("fields") or []:
                                    f_s = str(fld or "").strip()
                                    if f_s and f_s not in all_fields:
                                        all_fields.append(f_s)

                        field_cls = detect_unmapped_fields(
                            all_fields,
                            configured_fields=cfg_tenant_fields,
                            already_documented_text=documented_blob,
                        )
                        if field_cls["matched_tenant_fields"]:
                            idx_detected_tf[idx_name] = field_cls["matched_tenant_fields"][0]
                        if field_cls["unmapped_candidates"] or (st_rows and not field_cls["matched_tenant_fields"] and all_fields):
                            unmapped_data.append(
                                {
                                    "index": idx_name,
                                    "sourcetypes": [str(s.get("sourcetype") or "") for s in st_rows if isinstance(s, Mapping)][:10],
                                    "unmapped_candidate_fields": field_cls["unmapped_candidates"],
                                    "all_sample_fields": all_fields[:20],
                                    "reason": (
                                        "Contains unmapped candidate grouping/tenant fields"
                                        if field_cls["unmapped_candidates"]
                                        else "No configured tenant field detected in sampled events"
                                    ),
                                }
                            )

                        index_sourcetype_map[idx_name] = {
                            "index": idx_name,
                            "instance_id": inst_id,
                            "instance_label": inst_label,
                            "total_event_count": idx_meta.get("total_event_count"),
                            "datatype": idx_meta.get("datatype") or "event",
                            "sourcetypes": list(st_rows),
                            "tenant_fields_detected": field_cls["matched_tenant_fields"],
                            "unmapped_fields": field_cls["unmapped_candidates"],
                        }
                        created = self._lm.record_passive_discovery(
                            tool_name="splunk_list_indexes",
                            tool_args={"index": idx_name, "include_sourcetypes": True},
                            tool_output={
                                "ok": True,
                                "indexes": [dict(idx_meta)],
                                "index_sourcetype_map": {idx_name: list(st_rows)},
                                "confidence": 0.90,
                            },
                            learning_mode=eff_mode,
                            actor=actor,
                        )
                        for e in created:
                            saved_entries.append(e.to_dict())

                    self._probe_splunk_entities(
                        sp_client=sp_client,
                        index_sourcetype_map=index_sourcetype_map,
                        index_tenant_fields=idx_detected_tf,
                        configured_tenant_fields=cfg_tenant_fields,
                        earliest=earliest,
                        add_entity=_add_entity,
                        record_tenant=_record_tenant,
                        errors=errors,
                    )

                    if hasattr(sp_client, "list_users"):
                        try:
                            for usr in (sp_client.list_users(count=100) or [])[:100]:
                                if not isinstance(usr, Mapping):
                                    continue
                                cls_res = _classify_identity_role(usr)
                                if cls_res:
                                    role, r_lbl = cls_res
                                    uname = str(usr.get("username") or usr.get("name") or "").strip()
                                    roles_s = ", ".join(str(r) for r in (usr.get("roles") or []))
                                    tf, tv = extract_tenant_info(usr, cfg_tenant_fields)
                                    _add_entity(
                                        role,
                                        r_lbl,
                                        uname,
                                        f"Splunk user '{uname}' has roles [{roles_s or 'unspecified'}].",
                                        0.78,
                                        ["splunk", uname],
                                        tenant_field=tf,
                                        tenant_value=tv,
                                    )
                        except Exception as exc:
                            errors.append(f"[{inst_label}] list_users: {exc}")

                    if hasattr(sp_client, "list_saved_searches"):
                        try:
                            saved_list = sp_client.list_saved_searches(count=50) or []
                            for ss in saved_list[:20]:
                                if not isinstance(ss, Mapping) or ss.get("disabled") is True:
                                    continue
                                ss_name = str(ss.get("name") or "").strip()
                                ss_spl = str(ss.get("search") or "")
                                if not ss_name:
                                    continue
                                inferred_idx = infer_concrete_index_from_spl(ss_spl)
                                if inferred_idx and inferred_idx in index_sourcetype_map:
                                    index_sourcetype_map[inferred_idx].setdefault("detections", []).append(ss_name)
                        except Exception as exc:
                            errors.append(f"[{inst_label}] list_saved_searches: {exc}")

                except Exception as exc:
                    errors.append(f"[{inst_label}] scan failed: {exc}")

            # ------------------------------------------------------------------
            # Phase 2: Splunk ES Assets & Identities
            # ------------------------------------------------------------------
            for raw_es in splunk_es_clients:
                _es_id, es_label, es_client = self._unpack_client(raw_es)
                if es_client is None:
                    continue
                try:
                    if hasattr(es_client, "lookup_asset"):
                        assets = es_client.lookup_asset(query="", limit=150) or []
                        for asset in assets:
                            if not isinstance(asset, Mapping):
                                continue
                            cls_res = _classify_asset_role(asset)
                            if not cls_res:
                                continue
                            role, r_lbl = cls_res
                            name = str(
                                asset.get("nt_host") or asset.get("dns") or asset.get("ip") or ""
                            ).strip()
                            ip = str(asset.get("ip") or "").strip()
                            bunit = str(asset.get("bunit") or asset.get("owner") or "").strip()
                            cat = str(asset.get("category") or "").strip()
                            tf, tv = extract_tenant_info(asset, cfg_tenant_fields)
                            details = ", ".join(
                                p
                                for p in (
                                    f"ip={ip}" if ip and ip != name else "",
                                    f"category={cat}" if cat else "",
                                    f"owner/bunit={bunit}" if bunit else "",
                                    f"{tf}={tv}" if tf and tv else "",
                                )
                                if p
                            )
                            _add_entity(
                                role,
                                r_lbl,
                                name,
                                f"Splunk ES asset '{name}' classified as {r_lbl}"
                                + (f" ({details})." if details else "."),
                                0.86,
                                ["splunk_es", "asset", name, *(p for p in (ip, bunit) if p)],
                                tenant_field=tf,
                                tenant_value=tv,
                            )
                except Exception as exc:
                    errors.append(f"[{es_label}] lookup_asset: {exc}")

                try:
                    if hasattr(es_client, "lookup_identity"):
                        identities = es_client.lookup_identity(query="", limit=150) or []
                        for ident_row in identities:
                            if not isinstance(ident_row, Mapping):
                                continue
                            cls_res = _classify_identity_role(ident_row)
                            if not cls_res:
                                continue
                            role, r_lbl = cls_res
                            uname = str(
                                ident_row.get("identity")
                                or ident_row.get("email")
                                or ident_row.get("nick")
                                or ""
                            ).strip()
                            bunit = str(ident_row.get("bunit") or ident_row.get("category") or "").strip()
                            tf, tv = extract_tenant_info(ident_row, cfg_tenant_fields)
                            _add_entity(
                                role,
                                r_lbl,
                                uname,
                                f"Splunk ES identity '{uname}' classified as {r_lbl}"
                                + (f" (unit/category={bunit})." if bunit else "."),
                                0.85,
                                ["splunk_es", "identity", uname, *(p for p in (bunit,) if p)],
                                tenant_field=tf,
                                tenant_value=tv,
                            )
                except Exception as exc:
                    errors.append(f"[{es_label}] lookup_identity: {exc}")

        # ------------------------------------------------------------------
        # Phase 3: SentinelOne Deep Review (Agents, Apps, Exclusions, Sites)
        # ------------------------------------------------------------------
        if include_s1 and s1_clients:
            s1_summary = self._scan_sentinelone_fleet(
                s1_clients=s1_clients,
                cfg_tenant_fields=cfg_tenant_fields,
                add_entity=_add_entity,
                record_tenant=_record_tenant,
                eff_mode=eff_mode,
                actor=actor,
                saved_entries=saved_entries,
                errors=errors,
            )

        # ------------------------------------------------------------------
        # Phase 4: Historical Ticket / Alert Fatigue & Unmapped Ticket Mining
        # ------------------------------------------------------------------
        if include_tickets:
            stor_obj = storage
            if stor_obj is None:
                try:
                    stor_obj = self._lm._resolve_storage()
                except Exception:
                    stor_obj = None
            if stor_obj is not None:
                ticket_fp_summary = self._mine_ticket_history(
                    storage=stor_obj,
                    cfg_tenant_fields=cfg_tenant_fields,
                    documented_blob=documented_blob,
                    add_entity=_add_entity,
                    record_tenant=_record_tenant,
                    unmapped_data=unmapped_data,
                    errors=errors,
                )

        # ------------------------------------------------------------------
        # Phase 5: Persist Unmapped Data Notices & AI-Synthesized Lessons
        # ------------------------------------------------------------------
        for u_item in unmapped_data[:6]:
            u_idx = str(u_item.get("index") or u_item.get("source") or "telemetry")
            u_fields = [str(f) for f in (u_item.get("unmapped_candidate_fields") or []) if f]
            if not u_fields:
                continue
            entry = self._lm.upsert_discovery_lesson(
                fingerprint_key=f"unmapped_fields:{u_idx.lower()}",
                category="environment_fact",
                title=f"Unmapped Candidate Fields in {u_idx}: {', '.join(u_fields[:3])}",
                content=(
                    f"Detected unmapped grouping/tenant fields in '{u_idx}': {', '.join(u_fields)}. "
                    f"Add the primary tenant identifier field (e.g. {', '.join(cfg_tenant_fields[:2]) or 'tenant'}) "
                    "to AI Policy -> Tenant Fields if events belong to multi-tenant boundaries."
                ),
                tags=["splunk", "unmapped_data", u_idx, *u_fields[:4]],
                confidence=0.78,
                learning_mode=eff_mode,
                actor=actor,
            )
            if entry is not None:
                saved_entries.append(entry.to_dict())

        if discovered_entities or index_sourcetype_map:
            distilled = self._distill_entity_entries(
                index_sourcetype_map=index_sourcetype_map,
                discovered_entities=discovered_entities,
                llm_client=llm_client,
                llm_client_factory=llm_client_factory,
                guard=guard,
            )
            for item in distilled:
                entry = self._lm.upsert_discovery_lesson(
                    fingerprint_key=item["fingerprint_key"],
                    category=item["category"],
                    title=item["title"],
                    content=item["content"],
                    tags=item["tags"],
                    confidence=item["confidence"],
                    learning_mode=eff_mode,
                    actor=actor,
                )
                if entry is not None:
                    saved_entries.append(entry.to_dict())

        total_sourcetypes = sum(
            len(info.get("sourcetypes") or []) for info in index_sourcetype_map.values()
        )
        tenant_list = sorted(
            discovered_tenants.values(),
            key=lambda x: (str(x.get("field") or ""), str(x.get("value") or "")),
        )
        report = {
            "status": "completed",
            "last_scan_at": time.time(),
            "duration_seconds": round(time.time() - started_at, 2),
            "instances_scanned": instances_scanned,
            "indexes_discovered": len(index_sourcetype_map),
            "sourcetypes_mapped": total_sourcetypes,
            "entities_profiled": len(discovered_entities),
            "entries_saved": len(saved_entries),
            "index_sourcetype_map": index_sourcetype_map,
            "discovered_entities": discovered_entities,
            "discovered_tenants": tenant_list,
            "unmapped_data": unmapped_data[:20],
            "s1_summary": s1_summary,
            "ticket_fp_summary": ticket_fp_summary,
            "include_splunk": bool(include_splunk),
            "include_s1": bool(include_s1),
            "errors": errors[:25],
        }
        with self._lock:
            self._last_report = dict(report)
        return report

    def _probe_splunk_entities(
        self,
        *,
        sp_client: Any,
        index_sourcetype_map: Mapping[str, Mapping[str, Any]],
        index_tenant_fields: Mapping[str, str],
        configured_tenant_fields: Sequence[str],
        earliest: str,
        add_entity: Callable[..., None],
        record_tenant: Callable[[str, str, str], None],
        errors: list[str],
    ) -> None:
        """Probe concrete discovered indexes for tenant values, schedules, FP noise, and accounts."""
        run_search = getattr(sp_client, "run_search", None)
        if not callable(run_search):
            return

        target_indexes: list[str] = []
        for idx_name, info in index_sourcetype_map.items():
            sts = " ".join(
                str(s.get("sourcetype") or "") for s in (info.get("sourcetypes") or [])
            ).lower()
            idx_low = idx_name.lower()
            if idx_name in index_tenant_fields or any(
                kw in sts or kw in idx_low
                for kw in (
                    "winevent",
                    "security",
                    "auth",
                    "sysmon",
                    "pan:",
                    "cisco",
                    "fortinet",
                    "firewall",
                    "net",
                    "edr",
                    "linux",
                    "audit",
                    "azure",
                    "okta",
                    "o365",
                    "nessus",
                    "qualys",
                    "tenable",
                    "rapid7",
                )
            ):
                target_indexes.append(idx_name)
        if not target_indexes:
            target_indexes = list(index_sourcetype_map.keys())[:4]

        for idx_name in target_indexes[:6]:
            esc_idx = idx_name.replace("\\", "\\\\").replace('"', '\\"')
            tf_name = index_tenant_fields.get(idx_name, "")
            esc_tf = tf_name.replace("\\", "\\\\").replace('"', '\\"')
            tf_group_suffix = f', "{esc_tf}"' if tf_name else ""

            if tf_name:
                ten_spl = (
                    f'| tstats count values(sourcetype) as sourcetypes where index="{esc_idx}" '
                    f'by "{esc_tf}" | sort - count | head 40'
                )
                try:
                    tres = run_search(ten_spl, earliest=earliest, latest="now", count=40, timeout=20)
                    if isinstance(tres, Mapping) and tres.get("status") == "success":
                        for row in tres.get("results") or []:
                            if not isinstance(row, Mapping):
                                continue
                            tv = str(row.get(tf_name) or "").strip()
                            if tv:
                                record_tenant(tf_name, tv, f"splunk:{idx_name}")
                except Exception as exc:
                    errors.append(f"{idx_name} tenant breakdown: {exc}")

            acct_spl = (
                f'| tstats count values(sourcetype) as sourcetypes values(date_wday) as days '
                f'values(date_hour) as hours where index="{esc_idx}" '
                f'(user="*svc*" OR user="*admin*" OR user="*adm*" OR user="*scan*" OR '
                f'Account_Name="*svc*" OR Account_Name="*admin*") by user, src{tf_group_suffix} '
                f'| sort - count | head 25'
            )
            try:
                res = run_search(acct_spl, earliest=earliest, latest="now", count=25, timeout=20)
                if isinstance(res, Mapping) and res.get("status") == "success":
                    for row in res.get("results") or []:
                        if not isinstance(row, Mapping):
                            continue
                        uname = str(row.get("user") or row.get("Account_Name") or "").strip()
                        if not uname or uname in {"-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE"}:
                            continue
                        src = str(row.get("src") or "").strip()
                        cnt = row.get("count", 0)
                        sched = _format_schedule_window(row.get("days"), row.get("hours"))
                        row_tf, row_tv = (
                            (tf_name, str(row.get(tf_name) or "").strip())
                            if tf_name and str(row.get(tf_name) or "").strip()
                            else extract_tenant_info(row, configured_tenant_fields)
                        )
                        cls_res = _classify_identity_role({"identity": uname})
                        if cls_res:
                            role, r_lbl = cls_res
                            ten_phrase = f" at {row_tf}={row_tv}" if row_tf and row_tv else ""
                            sched_phrase = f" ({sched})" if sched else ""
                            add_entity(
                                role,
                                r_lbl,
                                uname,
                                f"Account '{uname}'{ten_phrase} observed {cnt} times in index={idx_name}{sched_phrase}"
                                + (f" originating from '{src}'." if src else "."),
                                0.82,
                                ["splunk", idx_name, uname, *(p for p in (src,) if p)],
                                tenant_field=row_tf,
                                tenant_value=row_tv,
                                schedule_hint=sched,
                            )
            except Exception as exc:
                errors.append(f"{idx_name} account probe: {exc}")

            scan_spl = (
                f'| tstats dc(dest_port) as dports dc(dest) as dhosts count '
                f'values(date_wday) as days values(date_hour) as hours '
                f'where index="{esc_idx}" by src{tf_group_suffix} '
                f'| where dports >= 15 OR dhosts >= 20 | sort - dports | head 12'
            )
            try:
                sres = run_search(scan_spl, earliest=earliest, latest="now", count=12, timeout=20)
                if isinstance(sres, Mapping) and sres.get("status") == "success":
                    for row in sres.get("results") or []:
                        if not isinstance(row, Mapping):
                            continue
                        src = str(row.get("src") or "").strip()
                        if not src:
                            continue
                        dports = row.get("dports", 0)
                        dhosts = row.get("dhosts", 0)
                        sched = _format_schedule_window(row.get("days"), row.get("hours"))
                        row_tf, row_tv = (
                            (tf_name, str(row.get(tf_name) or "").strip())
                            if tf_name and str(row.get(tf_name) or "").strip()
                            else extract_tenant_info(row, configured_tenant_fields)
                        )
                        ten_phrase = f" for {row_tf}={row_tv}" if row_tf and row_tv else ""
                        sched_phrase = f", runs {sched}" if sched else ""
                        add_entity(
                            "scanner",
                            "Candidate Vulnerability / Network Scanner",
                            src,
                            f"Source '{src}'{ten_phrase} exhibited scan fanout in index={idx_name} "
                            f"(distinct_ports={dports}, distinct_hosts={dhosts}{sched_phrase}). Verify authorized schedule.",
                            0.76,
                            ["splunk", idx_name, "scanner", src],
                            tenant_field=row_tf,
                            tenant_value=row_tv,
                            schedule_hint=sched,
                        )
            except Exception as exc:
                errors.append(f"{idx_name} scanner probe: {exc}")

            rmm_spl = (
                f'| tstats count values(sourcetype) as sourcetypes values(date_wday) as days '
                f'values(date_hour) as hours where index="{esc_idx}" '
                f'("*sccm*" OR "*intune*" OR "*connectwise*" OR "*screenconnect*" OR "*bigfix*" '
                f'OR "*rubrik*" OR "*veeam*" OR "*commvault*" OR "*ansible*" OR "*nessus*") '
                f'by host, src{tf_group_suffix} | sort - count | head 15'
            )
            try:
                rres = run_search(rmm_spl, earliest=earliest, latest="now", count=15, timeout=20)
                if isinstance(rres, Mapping) and rres.get("status") == "success":
                    for row in rres.get("results") or []:
                        if not isinstance(row, Mapping):
                            continue
                        target_name = str(row.get("src") or row.get("host") or "").strip()
                        if not target_name:
                            continue
                        sched = _format_schedule_window(row.get("days"), row.get("hours"))
                        row_tf, row_tv = (
                            (tf_name, str(row.get(tf_name) or "").strip())
                            if tf_name and str(row.get(tf_name) or "").strip()
                            else extract_tenant_info(row, configured_tenant_fields)
                        )
                        cls_res = _classify_asset_role(row)
                        role, r_lbl = cls_res or ("rmm_automation", "RMM / IT Management / Backup Baseline")
                        ten_phrase = f" at {row_tf}={row_tv}" if row_tf and row_tv else ""
                        sched_phrase = f" ({sched})" if sched else ""
                        add_entity(
                            role,
                            r_lbl,
                            target_name,
                            f"Recurring RMM/automation or backup telemetry observed on '{target_name}'{ten_phrase} in index={idx_name}{sched_phrase}.",
                            0.77,
                            ["splunk", idx_name, role, target_name],
                            tenant_field=row_tf,
                            tenant_value=row_tv,
                            schedule_hint=sched,
                        )
            except Exception as exc:
                errors.append(f"{idx_name} rmm/backup probe: {exc}")

    def _scan_sentinelone_fleet(
        self,
        *,
        s1_clients: Sequence[Any],
        cfg_tenant_fields: Sequence[str],
        add_entity: Callable[..., None],
        record_tenant: Callable[[str, str, str], None],
        eff_mode: str,
        actor: str,
        saved_entries: list[dict[str, Any]],
        errors: list[str],
    ) -> dict[str, Any]:
        """Deep read-only SentinelOne discovery across sites, agents, installed apps, exclusions & threats."""
        summary: dict[str, Any] = {
            "sites_count": 0,
            "agents_count": 0,
            "applications_count": 0,
            "exclusions_count": 0,
            "benign_threats_reviewed": 0,
        }
        for raw_s1 in s1_clients:
            _s1_id, s1_label, s1_client = self._unpack_client(raw_s1)
            if s1_client is None:
                continue

            if hasattr(s1_client, "list_sites"):
                try:
                    sites = s1_client.list_sites(limit=100) or []
                    summary["sites_count"] += len(sites)
                    for site in sites:
                        if not isinstance(site, Mapping):
                            continue
                        s_name = str(site.get("name") or "").strip()
                        tf, tv = extract_tenant_info(site, cfg_tenant_fields)
                        if tf and tv:
                            record_tenant(tf, tv, f"s1_site:{s_name}")
                        elif s_name:
                            record_tenant("s1_site", s_name, "sentinelone")
                except Exception as exc:
                    errors.append(f"[{s1_label}] list_sites: {exc}")

            if hasattr(s1_client, "list_agents"):
                try:
                    agents = s1_client.list_agents(limit=150) or []
                    summary["agents_count"] += len(agents)
                    if agents:
                        created = self._lm.record_passive_discovery(
                            tool_name="s1_list_agents",
                            tool_args={"limit": 150},
                            tool_output={"ok": True, "agents": agents, "confidence": 0.85},
                            learning_mode=eff_mode,
                            actor=actor,
                        )
                        for e in created:
                            saved_entries.append(e.to_dict())
                    for ag in agents:
                        if not isinstance(ag, Mapping):
                            continue
                        tf, tv = extract_tenant_info(ag, cfg_tenant_fields)
                        if tf and tv:
                            record_tenant(tf, tv, f"s1_agent:{ag.get('siteName') or ag.get('computerName') or ''}")
                except Exception as exc:
                    errors.append(f"[{s1_label}] list_agents: {exc}")

            if hasattr(s1_client, "list_installed_applications"):
                try:
                    apps = s1_client.list_installed_applications(limit=200) or []
                    summary["applications_count"] += len(apps)
                    for app in apps:
                        if not isinstance(app, Mapping):
                            continue
                        app_name = str(app.get("applicationName") or app.get("name") or "").strip()
                        if not app_name:
                            continue
                        cls_res = _classify_asset_role(app)
                        if not cls_res:
                            continue
                        role, r_lbl = cls_res
                        pub = str(app.get("publisher") or app.get("applicationVendor") or "").strip()
                        cnt = app.get("endpointsCount") or app.get("count") or 0
                        tf, tv = extract_tenant_info(app, cfg_tenant_fields)
                        add_entity(
                            role,
                            f"S1 Application ({r_lbl})",
                            app_name,
                            f"SentinelOne fleet software '{app_name}'"
                            + (f" by {pub}" if pub else "")
                            + (f" installed on {cnt} endpoint(s)" if cnt else "")
                            + "; expected authorized IT/security tooling when matching signed binary.",
                            0.82,
                            ["sentinelone", "installed_app", role, app_name],
                            tenant_field=tf,
                            tenant_value=tv,
                        )
                except Exception as exc:
                    errors.append(f"[{s1_label}] list_installed_applications: {exc}")

            if hasattr(s1_client, "list_exclusions"):
                try:
                    excls = s1_client.list_exclusions(limit=150) or []
                    summary["exclusions_count"] += len(excls)
                    excl_vals: list[str] = []
                    for ex in excls[:30]:
                        if not isinstance(ex, Mapping):
                            continue
                        val = str(ex.get("value") or "").strip()
                        ex_type = str(ex.get("type") or "").strip()
                        os_t = str(ex.get("osType") or "").strip()
                        if val:
                            excl_vals.append(f"{ex_type}/{os_t}: {val}" if ex_type else val)
                    if excl_vals:
                        entry = self._lm.upsert_discovery_lesson(
                            fingerprint_key=f"s1_exclusions:{s1_label}",
                            category="benign_tool",
                            title=f"SentinelOne Approved Exclusions Baseline ({s1_label})",
                            content=(
                                f"SentinelOne instance '{s1_label}' maintains {len(excls)} approved exclusion(s) "
                                "reflecting explicitly accepted software/paths: "
                                + "; ".join(excl_vals[:10])
                            ),
                            tags=["sentinelone", "exclusions", "benign_baseline"],
                            confidence=0.86,
                            learning_mode=eff_mode,
                            actor=actor,
                        )
                        if entry is not None:
                            saved_entries.append(entry.to_dict())
                except Exception as exc:
                    errors.append(f"[{s1_label}] list_exclusions: {exc}")

            if hasattr(s1_client, "list_service_users"):
                try:
                    susers = s1_client.list_service_users(limit=100) or []
                    for su in susers:
                        if not isinstance(su, Mapping):
                            continue
                        su_name = str(su.get("name") or "").strip()
                        if su_name:
                            add_entity(
                                "service_account",
                                "SentinelOne API Service User",
                                su_name,
                                f"Authorized SentinelOne automation service user '{su_name}' (role={su.get('role') or su.get('scope') or 'api'}).",
                                0.85,
                                ["sentinelone", "service_account", su_name],
                            )
                except Exception as exc:
                    errors.append(f"[{s1_label}] list_service_users: {exc}")

            if hasattr(s1_client, "list_threats"):
                try:
                    threats = s1_client.list_threats(limit=100) or []
                    benign_rows = []
                    for th in threats:
                        if not isinstance(th, Mapping):
                            continue
                        ti = th.get("threatInfo") if isinstance(th.get("threatInfo"), Mapping) else {}
                        verdict = str(ti.get("analystVerdict") or "").strip().lower()
                        if verdict in {"false_positive", "benign", "undefined"} or ti.get("incidentStatus") == "resolved":
                            benign_rows.append(th)
                    summary["benign_threats_reviewed"] += len(benign_rows)
                    if threats:
                        created = self._lm.record_passive_discovery(
                            tool_name="s1_list_threats",
                            tool_args={"limit": 100},
                            tool_output={"ok": True, "threats": threats[:30], "confidence": 0.78},
                            learning_mode=eff_mode,
                            actor=actor,
                        )
                        for e in created:
                            saved_entries.append(e.to_dict())
                except Exception as exc:
                    errors.append(f"[{s1_label}] list_threats: {exc}")
        return summary

    def _mine_ticket_history(
        self,
        *,
        storage: Any,
        cfg_tenant_fields: Sequence[str],
        documented_blob: str,
        add_entity: Callable[..., None],
        record_tenant: Callable[[str, str, str], None],
        unmapped_data: list[dict[str, Any]],
        errors: list[str],
    ) -> dict[str, Any]:
        """Mine historical tickets/alerts in local storage for alert-fatigue FP rules & tenant patterns."""
        summary: dict[str, Any] = {
            "alerts_reviewed": 0,
            "fp_patterns_found": 0,
            "top_noisy_rules": [],
        }
        try:
            alerts_fn = getattr(storage, "list_recent_alerts_history", None)
            alerts = alerts_fn(limit=400) if callable(alerts_fn) else []
        except Exception as exc:
            errors.append(f"ticket history load failed: {exc}")
            return summary

        summary["alerts_reviewed"] = len(alerts or [])
        rule_counts: dict[tuple[str, str, str], int] = {}
        seen_unmapped: set[str] = set()
        for row in alerts or []:
            if not isinstance(row, Mapping):
                continue
            src = str(row.get("source") or "ticket").strip()
            title = str(row.get("title") or "").strip()
            status = str(row.get("status") or "").strip().lower()
            raw_obj = row.get("raw") if isinstance(row.get("raw"), Mapping) else {}
            tf, tv = extract_tenant_info(raw_obj or row, cfg_tenant_fields)
            if not (tf and tv):
                tf, tv = extract_tenant_info(f"{title} {row.get('summary') or ''}", cfg_tenant_fields)
            if tf and tv:
                record_tenant(tf, tv, f"ticket:{src}")

            if isinstance(raw_obj, Mapping) and raw_obj:
                cls_f = detect_unmapped_fields(
                    [str(k) for k in raw_obj.keys()],
                    configured_fields=cfg_tenant_fields,
                    already_documented_text=documented_blob,
                )
                for uf in cls_f["unmapped_candidates"]:
                    ukey = f"{src}:{uf.lower()}"
                    if ukey not in seen_unmapped:
                        seen_unmapped.add(ukey)
                        unmapped_data.append(
                            {
                                "source": f"ticket:{src}",
                                "unmapped_candidate_fields": [uf],
                                "reason": "Observed unmapped tenant/grouping field in ticket payload",
                            }
                        )

            if title:
                ten_label = f"{tf}={tv}" if tf and tv else ""
                rk = (src, ten_label, title)
                rule_counts[rk] = rule_counts.get(rk, 0) + 1

            if any(w in status for w in ("closed", "resolved", "benign", "false", "dismissed")):
                blob = f"{title} {row.get('summary') or ''}"
                cls_res = _classify_asset_role({"notes": blob})
                if cls_res:
                    role, r_lbl = cls_res
                    ent_match = _SVC_OR_ADMIN_RE.search(blob) or _HOST_RE.search(blob) or _IP_RE.search(blob)
                    ent_name = ent_match.group(0) if ent_match else title[:48]
                    add_entity(
                        role,
                        f"Ticket Baseline ({r_lbl})",
                        ent_name,
                        f"Recurring closed/resolved {src} ticket '{title}'"
                        + (f" ({tf}={tv})" if tf and tv else "")
                        + " matches expected operational baseline.",
                        0.78,
                        ["ticket_history", src.lower(), role],
                        tenant_field=tf,
                        tenant_value=tv,
                    )

        top_rules = sorted(rule_counts.items(), key=lambda kv: -kv[1])[:8]
        for (src, ten_label, title), cnt in top_rules:
            summary["top_noisy_rules"].append({"source": src, "tenant": ten_label, "rule": title, "count": cnt})
            if cnt >= 3:
                summary["fp_patterns_found"] += 1
                tf_part, tv_part = ten_label.split("=", 1) if "=" in ten_label else ("", "")
                add_entity(
                    "fp_pattern",
                    "High-Volume Alert-Fatigue Candidate",
                    title,
                    f"Rule '{title}' triggered {cnt} times in {src} history"
                    + (f" for {ten_label}" if ten_label else "")
                    + "; candidate for precision scoping (specific host, service account, or schedule window).",
                    0.75,
                    ["alert_fatigue", src.lower(), "tuning"],
                    tenant_field=tf_part,
                    tenant_value=tv_part,
                )
        return summary

    def _distill_entity_entries(
        self,
        *,
        index_sourcetype_map: Mapping[str, Mapping[str, Any]],
        discovered_entities: Sequence[Mapping[str, Any]],
        llm_client: Any,
        llm_client_factory: Callable[[], Any] | None,
        guard: PromptAndSecretGuard,
    ) -> list[dict[str, Any]]:
        """Synthesize human-readable entity, tenant & alert-fatigue lessons from scan results."""
        if not discovered_entities:
            return []

        if llm_client is not None or llm_client_factory is not None:
            idx_summary = [
                {
                    "index": k,
                    "sourcetypes": [s.get("sourcetype") for s in (v.get("sourcetypes") or [])[:12]],
                    "tenant_fields": v.get("tenant_fields_detected") or [],
                }
                for k, v in list(index_sourcetype_map.items())[:15]
            ]
            sys_prompt = (
                "You are a Senior SOC Architect turning Splunk, ES, SentinelOne, and ticket discovery findings "
                "into concise, human-readable SOC institutional knowledge to reduce alert fatigue.\n"
                "Group findings cleanly by operational role AND tenant identifier (e.g. tenant=ACME) when present:\n"
                "- Vulnerability Scanners & exact recurring schedules (e.g. Fridays ~15:00)\n"
                "- RMM / IT Management & Backup tools (SCCM, ConnectWise, Rubrik, Veeam, etc.)\n"
                "- Privileged Admin Accounts & Service Accounts with approved origins\n"
                "- Jump Hosts, Gateways & High-Volume Alert-Fatigue precision scoping rules\n"
                "For every lesson, specify exact scope and verification checks (never blanket allowlists).\n"
                "NEVER write raw tool names. NEVER write wildcard index=*.\n"
                'Respond ONLY with JSON: {"lessons": [{"fingerprint_key": "stable_key", '
                '"category": "environment_fact|benign_tool|escalation_rule|playbook", '
                '"title": "...", "content": "...", "tags": ["..."], "confidence": 0.85}]}'
            )
            usr_prompt = json.dumps(
                {
                    "indexes": idx_summary,
                    "discovered_entities": list(discovered_entities)[:45],
                },
                ensure_ascii=False,
            )
            parsed, _p, _m = _call_llm_json(
                system_prompt=sys_prompt,
                user_prompt=usr_prompt,
                llm_client=llm_client,
                llm_client_factory=llm_client_factory,
            )
            if isinstance(parsed, dict) and isinstance(parsed.get("lessons"), list):
                ai_entries: list[dict[str, Any]] = []
                for idx_num, raw_l in enumerate(parsed["lessons"][:25]):
                    if not isinstance(raw_l, Mapping):
                        continue
                    title = str(guard.redact_text(str(raw_l.get("title") or ""))).strip()
                    content = str(guard.redact_text(str(raw_l.get("content") or ""))).strip()
                    if not title or not content:
                        continue
                    cat = _normalize_category(raw_l.get("category"), default="environment_fact")
                    fp_key = str(raw_l.get("fingerprint_key") or f"env_scan:{idx_num}:{title.lower()}").strip()
                    tags = sanitize_knowledge_tags(raw_l.get("tags")) or [cat]
                    try:
                        conf = max(0.5, min(0.95, float(raw_l.get("confidence", 0.84))))
                    except (TypeError, ValueError):
                        conf = 0.84
                    ai_entries.append(
                        {
                            "fingerprint_key": fp_key,
                            "category": cat,
                            "title": title[:120],
                            "content": content[:1200],
                            "tags": tags,
                            "confidence": conf,
                        }
                    )
                if ai_entries:
                    return ai_entries

        # Deterministic human-readable grouping per (SOC role, tenant).
        by_role_tenant: dict[tuple[str, str, str], list[Mapping[str, Any]]] = {}
        for ent in discovered_entities:
            role = str(ent.get("role") or "environment_fact")
            tf = str(ent.get("tenant_field") or "")
            tv = str(ent.get("tenant_value") or "")
            by_role_tenant.setdefault((role, tf, tv), []).append(ent)

        role_specs = {
            "scanner": (
                "benign_tool",
                "Discovered Vulnerability & Network Scanners",
                "Confirm scan window and target scope before escalating port-scan or auth-spray alerts from these sources: ",
                0.76,
            ),
            "rmm_automation": (
                "benign_tool",
                "Authorized RMM & IT Automation Tooling",
                "Expected IT management / scripting activity (verify signed binary, approved host, and change scope): ",
                0.79,
            ),
            "backup_tool": (
                "benign_tool",
                "Authorized Backup & Recovery Software",
                "Expected nightly/periodic bulk I/O or VSS activity (verify designated backup server and schedule): ",
                0.80,
            ),
            "admin_account": (
                "escalation_rule",
                "Privileged & Administrator Accounts Inventory",
                "Validate change-management tickets and originating jump host when these privileged accounts trigger alerts; escalate unauthorized interactive sessions immediately: ",
                0.84,
            ),
            "service_account": (
                "environment_fact",
                "Service & Automation Accounts Baseline",
                "Expected non-human service accounts; verify parent process and allowed host match normal automation, and escalate interactive shell activity (cmd/powershell): ",
                0.82,
            ),
            "jump_host": (
                "environment_fact",
                "Jump Hosts & Management Bastions",
                "Expected administrative conduit hosts; validate MFA and downstream target ticket when lateral movement alerts originate from: ",
                0.84,
            ),
            "proxy_egress": (
                "environment_fact",
                "Outbound Proxies, NAT & VPN Gateways",
                "Shared egress/gateway infrastructure (inspect downstream client host logs before attributing alerts to the gateway itself): ",
                0.84,
            ),
            "crown_jewel": (
                "escalation_rule",
                "Critical & Crown-Jewel Assets",
                "High-criticality assets requiring priority escalation and immediate Tier-2/3 review on suspicious activity: ",
                0.86,
            ),
            "fp_pattern": (
                "playbook",
                "Recurring Alert-Fatigue & False-Positive Tuning Targets",
                "High-frequency recurring rules requiring precision scoping (specific host, service account, or time window) rather than blanket suppression: ",
                0.76,
            ),
        }

        out: list[dict[str, Any]] = []
        for (role, tf, tv), items in by_role_tenant.items():
            cat, base_title, prefix, base_conf = role_specs.get(
                role,
                ("environment_fact", f"Discovered {role} Entities", "Observed SOC entities: ", 0.78),
            )
            title = f"{tf} {tv} — {base_title}" if (tf and tv) else base_title
            names = [str(it.get("name") or "") for it in items[:15] if it.get("name")]
            details = "; ".join(str(it.get("summary") or "") for it in items[:6] if it.get("summary"))
            avg_conf = max(
                base_conf,
                max((float(it.get("confidence", base_conf)) for it in items), default=base_conf),
            )
            content = f"{prefix}{', '.join(names)}. Details: {details}"
            extra_tags = [tf.lower(), tv.lower(), f"{tf.lower()}_{tv.lower()}"] if (tf and tv) else []
            tags = sanitize_knowledge_tags([role, *extra_tags, *[n.lower() for n in names[:5]]], max_tags=8) or [role]
            fp_key = f"env_role:{role}:{tf.lower()}:{tv.lower()}" if tv else f"env_role:{role}"
            out.append(
                {
                    "fingerprint_key": fp_key,
                    "category": cat,
                    "title": title[:120],
                    "content": content[:1400],
                    "tags": tags,
                    "confidence": avg_conf,
                }
            )
        return out


__all__ = [
    "SplunkEnvironmentScanner",
    "detect_unmapped_fields",
    "draft_lesson_with_ai",
    "extract_tenant_info",
    "infer_concrete_index_from_spl",
    "is_concrete_splunk_index",
    "sanitize_knowledge_tags",
    "synthesize_chat_turn_lesson",
]
