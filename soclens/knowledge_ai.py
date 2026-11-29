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


_SPECULATIVE_BLOCK_RE = re.compile(
    r"(?:^|\n|\s)(?:Verification\s+Check|Recommended\s+Next\s+Steps?|Recommendations?|Triage\s+Guidance|Next\s+Steps?)\s*:\s*.*?(?=\n\n|\Z)",
    re.IGNORECASE | re.DOTALL,
)
_SPECULATIVE_SENTENCE_RE = re.compile(
    r"(?:^|\s)(?:"
    r"If\s+unapproved[^.!?]*[.!?]?|"
    r"Cross-?reference[^.!?]*approved[^.!?]*[.!?]?|"
    r"Confirm\s+scan\s+window[^.!?]*[.!?]?|"
    r"Validate\s+change[- ]management[^.!?]*[.!?]?|"
    r"Verify\s+(?:authorized\s+schedule|scope/tenant\s+conditions|host,\s*account,\s*and\s*schedule)[^.!?]*[.!?]?|"
    r"Learned\s+from\s+analyst\s+conversation;\s*verify[^.!?]*[.!?]?|"
    r"Treat\s+matching\s+activity\s+within\s+this\s+scope\s+as\s+expected/authorized\s+baseline\s+after\s+confirming[^.!?]*[.!?]?|"
    r"Reference\s+this\s+verified\s+institutional\s+context\s+during\s+alert\s+triage[^.!?]*[.!?]?"
    r")",
    re.IGNORECASE,
)


def strip_speculative_recommendations(text: str, *, preserve_playbook: bool = False) -> str:
    """Remove unsolicited 'Verification Check' / 'If unapproved...' boilerplate from factual knowledge."""
    raw = str(text or "").strip()
    if not raw or preserve_playbook:
        return raw
    cleaned = _SPECULATIVE_BLOCK_RE.sub("", raw)
    cleaned = _SPECULATIVE_SENTENCE_RE.sub(" ", cleaned)
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    return cleaned or raw


def _match_known_tenant_id(
    candidate: str,
    known_tenants: Sequence[Mapping[str, Any]],
) -> tuple[str, str]:
    """Canonicalize a raw tenant string against ``discovered_tenants`` rows."""
    clean = str(candidate or "").strip()
    if not clean:
        return "", ""
    low = clean.lower()
    for t in known_tenants:
        if not isinstance(t, Mapping):
            continue
        tid = str(t.get("tenant_id") or "").strip()
        if not tid:
            continue
        tfield = str(t.get("tenant_field") or "tenant").strip()
        if tid.lower() == low:
            return tid, tfield
        disp = str(t.get("display_name") or "").strip()
        if disp and disp.lower() == low:
            return tid, tfield
        for alias in t.get("aliases") or ():
            if str(alias or "").strip().lower() == low:
                return tid, tfield
    return clean, ""


def resolve_tenant_binding(
    *,
    explicit_tenant_id: str = "",
    explicit_tenant_field: str = "",
    explicit_scope: str = "",
    data: Mapping[str, Any] | None = None,
    text: str = "",
    tags: Sequence[str] = (),
    source: str = "",
    category: str = "",
    configured_fields: Sequence[str] | None = None,
    known_tenants: Sequence[Mapping[str, Any]] = (),
    s1_site_mappings: Sequence[Mapping[str, Any]] = (),
) -> tuple[str, str, str]:
    """Resolve ``(tenant_id, tenant_field, tenant_scope)`` using explicit args, telemetry fields, and entity map."""
    clean_scope = str(explicit_scope or "").strip().lower()
    clean_exp_tid = str(explicit_tenant_id or "").strip()
    clean_exp_tfield = str(explicit_tenant_field or "").strip()

    if clean_scope == "global" and not clean_exp_tid:
        return "", "", "global"

    if clean_exp_tid:
        canon_tid, known_field = _match_known_tenant_id(clean_exp_tid, known_tenants)
        return canon_tid, (clean_exp_tfield or known_field or "tenant"), "tenant"

    if isinstance(data, Mapping) and data:
        df, dv = extract_tenant_info(data, configured_fields)
        if df and dv:
            canon_tid, known_field = _match_known_tenant_id(dv, known_tenants)
            return canon_tid, (df or known_field or "tenant"), "tenant"

    combined_text = "\n".join(
        part
        for part in (
            str(text or "").strip(),
            " ".join(str(t).strip() for t in tags if str(t).strip()),
        )
        if part
    )
    if combined_text:
        tf, tv = extract_tenant_info(combined_text, configured_fields)
        if tf and tv:
            canon_tid, known_field = _match_known_tenant_id(tv, known_tenants)
            return canon_tid, (tf or known_field or "tenant"), "tenant"

    # Entity-resolution against discovered_tenants (aliases, index prefixes, unique hosts/indexes) & S1 site mappings
    matched_candidates: list[tuple[str, str]] = []
    seen_cands: set[str] = set()
    low_blob = combined_text.lower()

    if low_blob and known_tenants:
        for t in known_tenants:
            if not isinstance(t, Mapping):
                continue
            tid = str(t.get("tenant_id") or "").strip()
            if not tid:
                continue
            tfield = str(t.get("tenant_field") or "tenant").strip() or "tenant"
            tokens_to_check = [tid]
            disp = str(t.get("display_name") or "").strip()
            if len(disp) >= 3:
                tokens_to_check.append(disp)
            for al in t.get("aliases") or ():
                al_s = str(al or "").strip()
                if len(al_s) >= 3:
                    tokens_to_check.append(al_s)

            hit = False
            for tok in tokens_to_check:
                if len(tok) < 2:
                    continue
                if re.search(rf"(?<![A-Za-z0-9]){re.escape(tok)}(?![A-Za-z0-9])", combined_text, re.IGNORECASE):
                    hit = True
                    break
                # Match index prefix like index=1042_firewall -> tenant 1042
                if re.search(rf"(?:index\s*=\s*|_)({re.escape(tok)})_[A-Za-z0-9_-]+", combined_text, re.IGNORECASE):
                    hit = True
                    break
                if re.search(rf"\b{re.escape(tok)}_[A-Za-z0-9_-]+", combined_text, re.IGNORECASE):
                    hit = True
                    break
            if hit and tid.lower() not in seen_cands:
                seen_cands.add(tid.lower())
                matched_candidates.append((tid, tfield))

        if not matched_candidates:
            # Check uniquely-owned indexes and hosts across known_tenants
            index_owners: dict[str, list[tuple[str, str]]] = {}
            host_owners: dict[str, list[tuple[str, str]]] = {}
            for t in known_tenants:
                if not isinstance(t, Mapping):
                    continue
                tid = str(t.get("tenant_id") or "").strip()
                tfield = str(t.get("tenant_field") or "tenant").strip() or "tenant"
                if not tid:
                    continue
                for idx_name in t.get("indexes") or ():
                    ix = str(idx_name or "").strip().lower()
                    if ix:
                        index_owners.setdefault(ix, []).append((tid, tfield))
                for host_name in t.get("hosts") or ():
                    hn = str(host_name or "").strip().lower()
                    if len(hn) >= 4:
                        host_owners.setdefault(hn, []).append((tid, tfield))
            for ix, owners in index_owners.items():
                if len(owners) == 1 and re.search(rf"(?<![A-Za-z0-9_]){re.escape(ix)}(?![A-Za-z0-9_])", low_blob):
                    tid, tfield = owners[0]
                    if tid.lower() not in seen_cands:
                        seen_cands.add(tid.lower())
                        matched_candidates.append((tid, tfield))
            if not matched_candidates:
                for hn, owners in host_owners.items():
                    if len(owners) == 1 and re.search(rf"(?<![A-Za-z0-9_.-]){re.escape(hn)}(?![A-Za-z0-9_.-])", low_blob):
                        tid, tfield = owners[0]
                        if tid.lower() not in seen_cands:
                            seen_cands.add(tid.lower())
                            matched_candidates.append((tid, tfield))

    if not matched_candidates and low_blob and s1_site_mappings:
        for sm in s1_site_mappings:
            if not isinstance(sm, Mapping):
                continue
            tid = str(sm.get("tenant_id") or "").strip()
            if not tid:
                continue
            for cand in (sm.get("site_name"), sm.get("site_id")):
                cs = str(cand or "").strip()
                if len(cs) >= 3 and re.search(rf"(?<![A-Za-z0-9]){re.escape(cs)}(?![A-Za-z0-9])", combined_text, re.IGNORECASE):
                    if tid.lower() not in seen_cands:
                        seen_cands.add(tid.lower())
                        matched_candidates.append((tid, "s1_site"))
                    break

    if len(matched_candidates) == 1:
        return matched_candidates[0][0], matched_candidates[0][1], "tenant"

    if str(source or "").strip().lower() == "base_seed":
        return "", "", "global"
    if str(category or "").strip().lower() == "playbook" and not matched_candidates:
        return "", "", "global"

    return "", "", "unmapped"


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
            "You are a Senior SOC Knowledge Engineer recording pure factual institutional knowledge "
            "from a completed security investigation.\n"
            "Rules:\n"
            "1. Record ONLY verified factual observations: which tenant/client, IP, host, account, tool, "
            "index/sourcetype, or schedule was observed and what behavior occurred.\n"
            "2. NEVER include speculative advice, 'Verification Check:' sections, 'If unapproved...' clauses, "
            "'Cross-reference...' instructions, or guessing.\n"
            "3. NEVER mention which SOCLens tools or APIs were invoked (NEVER write 'Corroborated via' "
            "or tool identifiers like splunk_search, local_search_soc_knowledge, s1_list_agents).\n"
            "4. NEVER copy markdown headings like 'Executive Summary' or opaque alert UUIDs into title or body.\n"
            "5. Output ONLY valid JSON: "
            '{"should_save": true, "category": "environment_fact|playbook|escalation_rule|benign_tool|watchlist|takeaway", '
            '"title": "Concise human-readable title (4-10 words)", '
            '"content": "1-3 crisp factual sentences stating only what was observed and which tenant/scope it belongs to.", '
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
            ai_cat = _normalize_category(parsed.get("category"), default="takeaway")
            ai_content = _CORROBORATED_VIA_RE.sub("", str(parsed.get("content") or "")).strip()
            ai_content = strip_speculative_recommendations(
                ai_content,
                preserve_playbook=(ai_cat in ("playbook", "escalation_rule")),
            )
            if ai_title and ai_content and ai_title.lower() not in _GENERIC_HEADINGS:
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
    body = strip_speculative_recommendations(
        body,
        preserve_playbook=(category in ("playbook", "escalation_rule")),
    )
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
    tenant_fields: Sequence[str] | None = None,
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
        "You are a Senior SOC Knowledge Engineer helping an analyst record pure institutional SOC knowledge.\n"
        "The analyst is telling you what is observed, authorized, or escalated in plain language. Your job is to:\n"
        "1. Write a clear, concise, human-readable Title (4-10 words).\n"
        "2. Choose the single best Category from: environment_fact, benign_tool, escalation_rule, playbook, watchlist, takeaway.\n"
        "3. Generate 3-6 crisp lowercase Tags (entity type, tool/platform, tenant, role like scanner/admin_account/service_account/jump_host/splunk_index). NEVER use SOCLens internal tool names.\n"
        "4. Write a crisp, pure factual Knowledge Body (1-3 sentences) stating only what the entity/pattern is, its exact tenant/host/index/schedule scope, and its confirmed status from the analyst's note.\n"
        "   NEVER add unsolicited 'Verification Check:', 'If unapproved...', or speculative next-step advice unless the analyst explicitly chose playbook.\n"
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
        clean_base = base_text.rstrip(".")
        if norm_disp == "good" and "authorized" not in clean_base.lower() and "benign" not in clean_base.lower():
            content = f"{clean_base} (analyst-confirmed authorized baseline)."
        elif norm_disp == "bad" and "escalat" not in clean_base.lower():
            content = f"{clean_base} (analyst-flagged high-risk pattern for escalation)."
        else:
            content = f"{clean_base}."
        if not tags:
            tags = sanitize_knowledge_tags([category, norm_disp] if norm_disp else [category])

    content = strip_speculative_recommendations(
        content,
        preserve_playbook=(norm_disp == "playbook" or category in ("playbook", "escalation_rule")),
    )
    draft_guard = guard.scan_candidate(f"{title}\n{content}")
    if not draft_guard.allowed:
        raise ValueError("; ".join(draft_guard.blocked_reasons))

    clean_title = str(guard.redact_text(title)).strip()
    clean_content = str(guard.redact_text(content)).strip()
    clean_tags = sanitize_knowledge_tags(
        [str(guard.redact_text(t)) for t in tags],
        max_tags=8,
    ) or [category]
    det_tfield, det_tid = extract_tenant_info(f"{safe_note}\n{safe_ctx}\n{clean_content}", tenant_fields)
    det_scope = "tenant" if det_tid else ("global" if category == "playbook" else "unmapped")

    return {
        "draft": {
            "title": clean_title,
            "category": category,
            "tags": clean_tags,
            "content": clean_content,
            "tenant_id": det_tid,
            "tenant_field": det_tfield,
            "tenant_scope": det_scope,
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
            "Extract pure factual institutional knowledge ONLY if the turn reveals or confirms a real SOC fact "
            "(such as which account is an admin at a tenant like tenant=ACME / cust_id=1042, a recurring scanner/backup/RMM schedule, "
            "an authorized tool baseline, or an observed host/IP role).\n"
            "If the turn is purely a temporary question with no settled fact or baseline, return {\"should_save\": false}.\n"
            "NEVER add speculative 'Verification Check:', 'If unapproved...', or next-step advice. NEVER cite internal tool names or index=*.\n"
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
            ai_cat = _normalize_category(parsed.get("category"), default="environment_fact")
            ai_content = _CORROBORATED_VIA_RE.sub("", str(parsed.get("content") or "")).strip()
            ai_content = strip_speculative_recommendations(
                ai_content,
                preserve_playbook=(ai_cat in ("playbook", "escalation_rule")),
            )
            if ai_title and ai_content and ai_title.lower() not in _GENERIC_HEADINGS:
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
        "content": clean_fact.rstrip(".") + ".",
        "category": category,
        "tags": d_tags or [category],
        "tenant_id": t_val if (t_field and t_val) else "",
        "tenant_field": t_field if (t_field and t_val) else "",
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

    def reset_report(self) -> None:
        """Reset in-memory environment scan report back to clean idle state."""
        with self._lock:
            self._last_report = {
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
        cancel_check: Callable[[], bool] | None = None,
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

        def _is_cancelled() -> bool:
            if cancel_check is None:
                return False
            try:
                return bool(cancel_check())
            except Exception:
                return False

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

        def _record_tenant(
            field_name: str,
            val: str,
            source_hint: str,
            *,
            index_name: str = "",
            s1_site: str = "",
            host_name: str = "",
            user_name: str = "",
            role_name: str = "",
            alias_name: str = "",
        ) -> None:
            clean_v = str(guard.redact_text(val)).strip()
            clean_f = str(field_name or "tenant").strip()
            if not clean_v or clean_v in {"-", "*"}:
                return
            key = clean_v.lower()
            rec = discovered_tenants.setdefault(
                key,
                {
                    "field": clean_f,
                    "value": clean_v,
                    "sources": [],
                    "indexes": [],
                    "s1_sites": [],
                    "hosts": [],
                    "users": [],
                    "roles": [],
                    "aliases": [],
                },
            )
            if clean_f and rec["field"] in {"", "tenant", "s1_site"} and clean_f not in {"s1_site"}:
                rec["field"] = clean_f
            for lst_key, item_val in (
                ("sources", source_hint),
                ("indexes", index_name),
                ("s1_sites", s1_site),
                ("hosts", host_name),
                ("users", user_name),
                ("roles", role_name),
                ("aliases", alias_name),
            ):
                s_item = str(guard.redact_text(item_val)).strip() if item_val else ""
                if s_item and s_item not in rec[lst_key] and len(rec[lst_key]) < 40:
                    rec[lst_key].append(s_item)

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
            index_name: str = "",
            non_alert_observation: bool = False,
        ) -> None:
            clean_name = str(guard.redact_text(name)).strip()
            if not clean_name:
                return
            t_v = str(guard.redact_text(tenant_value)).strip()
            t_f = str(tenant_field or "").strip()
            if t_f and t_v:
                is_user_role = role in ("admin_account", "service_account")
                _record_tenant(
                    t_f,
                    t_v,
                    f"{role}:{clean_name}",
                    index_name=index_name,
                    host_name="" if is_user_role else clean_name,
                    user_name=clean_name if is_user_role else "",
                    role_name=role,
                )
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
                    "index_name": index_name,
                    "non_alert_observation": bool(non_alert_observation),
                    "tags": sanitize_knowledge_tags([role, *extra_tags, *tags]),
                }
            )

        existing_entries = self._lm.list_entries(limit=300)
        documented_blob = "\n".join(f"{e.title} {e.content}" for e in existing_entries)

        stor_obj = storage
        if stor_obj is None:
            try:
                stor_obj = self._lm._resolve_storage()
            except Exception:
                stor_obj = None

        existing_alert_blob = ""
        if stor_obj is not None:
            try:
                alerts_fn = getattr(stor_obj, "list_recent_alerts_history", None)
                recent_alerts = alerts_fn(limit=400) if callable(alerts_fn) else []
                existing_alert_blob = "\n".join(
                    f"{a.get('title') or ''} {a.get('summary') or ''} {a.get('alert_id') or ''}"
                    for a in (recent_alerts or [])
                    if isinstance(a, Mapping)
                ).lower()
            except Exception:
                existing_alert_blob = ""

        # ------------------------------------------------------------------
        # Phase 1: Index-first -> Sourcetypes -> Tenant Fields & FP Probes
        # ------------------------------------------------------------------
        instances_scanned = 0
        if include_splunk and not _is_cancelled():
            for raw_sp in splunk_clients:
                if _is_cancelled():
                    break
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
                        if _is_cancelled():
                            break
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

                    if not _is_cancelled():
                        self._probe_splunk_entities(
                            sp_client=sp_client,
                            index_sourcetype_map=index_sourcetype_map,
                            index_tenant_fields=idx_detected_tf,
                            configured_tenant_fields=cfg_tenant_fields,
                            earliest=earliest,
                            add_entity=_add_entity,
                            record_tenant=_record_tenant,
                            existing_alert_blob=existing_alert_blob,
                            cancel_check=_is_cancelled,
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
                if _is_cancelled():
                    break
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
        if include_s1 and s1_clients and not _is_cancelled():
            s1_summary = self._scan_sentinelone_fleet(
                s1_clients=s1_clients,
                cfg_tenant_fields=cfg_tenant_fields,
                add_entity=_add_entity,
                record_tenant=_record_tenant,
                eff_mode=eff_mode,
                actor=actor,
                saved_entries=saved_entries,
                cancel_check=_is_cancelled,
                errors=errors,
            )

        # ------------------------------------------------------------------
        # Phase 4: Historical Ticket / Alert Fatigue & Unmapped Ticket Mining
        # ------------------------------------------------------------------
        if include_tickets and stor_obj is not None and not _is_cancelled():
            ticket_fp_summary = self._mine_ticket_history(
                storage=stor_obj,
                cfg_tenant_fields=cfg_tenant_fields,
                documented_blob=documented_blob,
                add_entity=_add_entity,
                record_tenant=_record_tenant,
                unmapped_data=unmapped_data,
                cancel_check=_is_cancelled,
                errors=errors,
            )

        if _is_cancelled():
            total_sourcetypes = sum(
                len(info.get("sourcetypes") or []) for info in index_sourcetype_map.values()
            )
            tenant_list = sorted(
                discovered_tenants.values(),
                key=lambda x: (str(x.get("field") or ""), str(x.get("value") or "")),
            )
            report = {
                "status": "cancelled",
                "cancelled": True,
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

        # Persist all discovered tenants into discovered_tenants registry before lesson distillation
        if stor_obj is not None and callable(getattr(stor_obj, "upsert_discovered_tenant", None)):
            for t_rec in discovered_tenants.values():
                t_val = str(t_rec.get("value") or "").strip()
                if not t_val:
                    continue
                try:
                    stor_obj.upsert_discovered_tenant(
                        tenant_id=t_val,
                        display_name=t_val,
                        tenant_field=str(t_rec.get("field") or "tenant"),
                        aliases=t_rec.get("aliases") or (),
                        sources=t_rec.get("sources") or (),
                        indexes=t_rec.get("indexes") or (),
                        s1_sites=t_rec.get("s1_sites") or (),
                        hosts=t_rec.get("hosts") or (),
                        users=t_rec.get("users") or (),
                        roles=t_rec.get("roles") or (),
                    )
                except Exception:
                    pass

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
                    f"Detected unmapped grouping/tenant fields in '{u_idx}': {', '.join(u_fields)}."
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
                if _is_cancelled():
                    break
                is_non_alert = bool(item.get("non_alert_observation"))
                item_tags = list(item.get("tags") or ())
                if is_non_alert:
                    for req_tag in ("non_alert_observation", "needs_review"):
                        if req_tag not in item_tags:
                            item_tags.append(req_tag)
                entry = self._lm.upsert_discovery_lesson(
                    fingerprint_key=item["fingerprint_key"],
                    category=item["category"],
                    title=item["title"],
                    content=item["content"],
                    tags=item_tags,
                    confidence=item["confidence"],
                    learning_mode=eff_mode,
                    actor=actor,
                    tenant_id=str(item.get("tenant_id") or ""),
                    tenant_field=str(item.get("tenant_field") or ""),
                    force_pending=is_non_alert,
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
        record_tenant: Callable[..., None],
        existing_alert_blob: str = "",
        cancel_check: Callable[[], bool] | None = None,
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
            if cancel_check and cancel_check():
                return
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
                                record_tenant(tf_name, tv, f"splunk:{idx_name}", index_name=idx_name)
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
                                index_name=idx_name,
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
                        sched_phrase = f", observed {sched}" if sched else ""
                        is_non_alert = bool(src and src.lower() not in (existing_alert_blob or ""))
                        add_entity(
                            "scanner",
                            "Observed Port Fanout / Scanner Source",
                            src,
                            f"Source '{src}'{ten_phrase} was observed performing port/host fanout in index={idx_name} "
                            f"(distinct_ports={dports}, distinct_hosts={dhosts}{sched_phrase}).",
                            0.76,
                            ["splunk", idx_name, "scanner", src],
                            tenant_field=row_tf,
                            tenant_value=row_tv,
                            schedule_hint=sched,
                            index_name=idx_name,
                            non_alert_observation=is_non_alert,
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
                            index_name=idx_name,
                        )
            except Exception as exc:
                errors.append(f"{idx_name} rmm/backup probe: {exc}")

    def _scan_sentinelone_fleet(
        self,
        *,
        s1_clients: Sequence[Any],
        cfg_tenant_fields: Sequence[str],
        add_entity: Callable[..., None],
        record_tenant: Callable[..., None],
        eff_mode: str,
        actor: str,
        saved_entries: list[dict[str, Any]],
        cancel_check: Callable[[], bool] | None = None,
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
            if cancel_check and cancel_check():
                return summary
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
                            record_tenant(tf, tv, f"s1_site:{s_name}", s1_site=s_name, alias_name=s_name)
                        elif s_name:
                            record_tenant("s1_site", s_name, "sentinelone", s1_site=s_name)
                except Exception as exc:
                    errors.append(f"[{s1_label}] list_sites: {exc}")

            if hasattr(s1_client, "list_agents") and not (cancel_check and cancel_check()):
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

            if hasattr(s1_client, "list_installed_applications") and not (cancel_check and cancel_check()):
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

            if hasattr(s1_client, "list_exclusions") and not (cancel_check and cancel_check()):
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

            if hasattr(s1_client, "list_service_users") and not (cancel_check and cancel_check()):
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

            if hasattr(s1_client, "list_threats") and not (cancel_check and cancel_check()):
                try:
                    threats = s1_client.list_threats(limit=100) or []
                    benign_rows = []
                    for th in threats:
                        if not isinstance(th, Mapping):
                            continue
                        raw_ti = th.get("threatInfo")
                        ti: Mapping[Any, Any] = raw_ti if isinstance(raw_ti, Mapping) else {}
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
        record_tenant: Callable[..., None],
        unmapped_data: list[dict[str, Any]],
        cancel_check: Callable[[], bool] | None = None,
        errors: list[str],
    ) -> dict[str, Any]:
        """Mine historical tickets/alerts in local storage for alert-fatigue FP rules & tenant patterns."""
        summary: dict[str, Any] = {
            "alerts_reviewed": 0,
            "fp_patterns_found": 0,
            "top_noisy_rules": [],
        }
        if cancel_check and cancel_check():
            return summary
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
                "into concise, pure factual SOC institutional knowledge.\n"
                "Group findings cleanly by operational role AND tenant identifier (e.g. tenant=ACME) when present:\n"
                "- Observed Scanners / Port-Fanout Sources & schedules (e.g. Fridays ~15:00)\n"
                "- Observed RMM / IT Management & Backup tools (SCCM, ConnectWise, Rubrik, Veeam, etc.)\n"
                "- Observed Privileged Admin Accounts & Service Accounts with observed origins\n"
                "- Observed Jump Hosts, Gateways & High-Volume Alert Rules\n"
                "Record ONLY what was observed and which tenant/index/host it belongs to. NEVER write 'Verification Check:', "
                "'If unapproved...', 'Cross-reference...', or speculative recommendations. NEVER write raw tool names or index=*.\n"
                'Respond ONLY with JSON: {"lessons": [{"fingerprint_key": "stable_key", '
                '"category": "environment_fact|benign_tool|escalation_rule|playbook", '
                '"tenant_id": "optional_tenant_id", "tenant_field": "optional_field", '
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
                    cat = _normalize_category(raw_l.get("category"), default="environment_fact")
                    content = strip_speculative_recommendations(
                        str(guard.redact_text(str(raw_l.get("content") or ""))).strip(),
                        preserve_playbook=(cat in ("playbook", "escalation_rule")),
                    )
                    if not title or not content:
                        continue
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
                            "tenant_id": str(raw_l.get("tenant_id") or "").strip(),
                            "tenant_field": str(raw_l.get("tenant_field") or "").strip(),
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
                "environment_fact",
                "Observed Port-Fanout & Scanner Sources",
                "Observed port-fanout / scanner sources: ",
                0.76,
            ),
            "rmm_automation": (
                "benign_tool",
                "Observed RMM & IT Automation Tooling",
                "Observed RMM / IT management tooling: ",
                0.79,
            ),
            "backup_tool": (
                "benign_tool",
                "Observed Backup & Recovery Software",
                "Observed backup and recovery tooling: ",
                0.80,
            ),
            "admin_account": (
                "environment_fact",
                "Observed Privileged & Administrator Accounts",
                "Observed privileged / administrator accounts: ",
                0.84,
            ),
            "service_account": (
                "environment_fact",
                "Observed Service & Automation Accounts",
                "Observed non-human service accounts: ",
                0.82,
            ),
            "jump_host": (
                "environment_fact",
                "Observed Jump Hosts & Management Bastions",
                "Observed jump hosts / management bastions: ",
                0.84,
            ),
            "proxy_egress": (
                "environment_fact",
                "Observed Outbound Proxies, NAT & VPN Gateways",
                "Observed outbound proxy / gateway infrastructure: ",
                0.84,
            ),
            "crown_jewel": (
                "environment_fact",
                "Observed Critical & Crown-Jewel Assets",
                "Observed high-criticality assets: ",
                0.86,
            ),
            "fp_pattern": (
                "environment_fact",
                "High-Frequency Recurring Alert Rules",
                "Observed high-frequency recurring alert rules: ",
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
            is_non_alert = any(bool(it.get("non_alert_observation")) for it in items)
            content = strip_speculative_recommendations(f"{prefix}{', '.join(names)}. Details: {details}")
            extra_tags = [tf.lower(), tv.lower(), f"{tf.lower()}_{tv.lower()}"] if (tf and tv) else []
            if is_non_alert:
                extra_tags.extend(["non_alert_observation", "needs_review"])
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
                    "tenant_id": tv,
                    "tenant_field": tf,
                    "non_alert_observation": is_non_alert,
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
    "resolve_tenant_binding",
    "sanitize_knowledge_tags",
    "strip_speculative_recommendations",
    "synthesize_chat_turn_lesson",
]
