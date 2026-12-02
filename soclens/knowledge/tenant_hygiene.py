"""Tenant field extraction, binding resolution, tag sanitization, and SPL index hygiene."""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping, Sequence
from typing import Any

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
