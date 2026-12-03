"""Read-only SPL command lexer/validator and tool allowlist constants."""

from __future__ import annotations

import re
from collections.abc import Callable

from soclens.agent.policy import (
    register_readonly_tool_names,
)

type ClientOrFactory[TClient] = TClient | Callable[[], TClient | None] | None

FORBIDDEN_MUTATING_METHOD_NAMES: frozenset[str] = frozenset(
    {
        # RecordedFutureClient (9)
        "create_list",
        "add_entity",
        "remove_entity",
        "replace_entity_tags",
        "update_playbook_alert",
        "update_alerts_v2",
        "create_case",
        "update_case",
        "pfi_query_pipeline",
        # SentinelOneClient — sites, policy & tokens/secrets (11)
        "create_site",
        "duplicate_site",
        "update_site",
        "expire_site",
        "reactivate_site",
        "regenerate_site_key",
        "rotate_site_token",
        "get_site_token",
        "update_site_policy",
        "revert_site_policy",
        "delete_site",
        # SentinelOneClient — endpoint actions (13)
        "disconnect_agent",
        "connect_agent",
        "initiate_scan",
        "abort_scan",
        "reboot_agent",
        "move_agents_to_site",
        "uninstall_agent",
        "add_agent_tags",
        "remove_agent_tags",
        "fetch_agent_logs",
        "fetch_logs",
        "decommission_agents",
        "decommission",
        # SentinelOneClient — threat & cloud alert mutations/mitigations (7)
        "update_threat_verdict",
        "update_threat_incident_status",
        "mitigate_threat",
        "add_threat_to_exclusions",
        "add_threat_note",
        "update_cloud_alert_verdict",
        "update_cloud_alert_incident_status",
        # SentinelOneClient — exclusions & blocklist writes (7)
        "create_exclusion",
        "update_exclusion",
        "clone_exclusions",
        "delete_exclusions",
        "add_to_blocklist",
        "update_blocklist",
        "remove_from_blocklist",
        # SentinelOneClient — users, service users, RBAC & token minting (13)
        "create_user",
        "update_user",
        "delete_user",
        "delete_users",
        "send_reset_password_email",
        "reset_2fa",
        "delete_2fa",
        "logout_user",
        "create_service_user",
        "update_service_user",
        "delete_service_user",
        "delete_service_users",
        "generate_service_user_token",
        # SplunkClient (3)
        "dispatch_saved_search",
        "cancel_job",
        "_cancel_search_job",
        # SplunkESClient & module-level ES writers (21)
        "update_notable",
        "set_correlation_search_enabled",
        "set_detection_operational_mode",
        "update_es_detection",
        "clone_es_detection_version",
        "dispatch_es_detection_backfill",
        "add_threat_intel_entry",
        "create_finding",
        "bulk_create_findings",
        "create_investigation",
        "update_investigation",
        "add_findings_to_investigation",
        "bulk_update_findings",
        "create_note",
        "add_note_hybrid",
        "update_note",
        "delete_note",
        "update_risk_score",
        "triage_findings_hybrid",
        "dispatch_adaptive_response",
        "save_splunk_es_saved_view",
        "delete_splunk_es_saved_view",
        # SplunkRFEnricher / splunk_rf_enrichment.py (1)
        "write_enrichment_to_notable",
    }
)

FORBIDDEN_SPL_COMMANDS: frozenset[str] = frozenset(
    {
        "outputlookup",
        "outputcsv",
        "outputtext",
        "outputtelemetry",
        "collect",
        "tscollect",
        "mcollect",
        "meventcollect",
        "stash",
        "summaryindex",
        "dump",
        "dbxoutput",
        "dbxquery",
        "sendtoparquet",
        "export",
        "sendemail",
        "sendalert",
        "sendmodalert",
        "sendresults",
        "alert",
        "webhook",
        "trigger",
        "run",
        "runshellscript",
        "script",
        "map",
        "savedsearch",
        "delete",
        "rest",
        "crawl",
        "curl",
        "http",
        "put",
        "post",
        "patch",
        "update",
        "modify",
    }
)

READONLY_TOOL_NAMES: frozenset[str] = frozenset(
    {
        # Splunk SPL (3)
        "splunk_search",
        "splunk_list_indexes",
        "splunk_list_saved_searches",
        # Splunk ES (7)
        "splunk_es_list_notables",
        "splunk_es_get_finding",
        "splunk_es_list_investigations",
        "splunk_es_list_risk_events",
        "splunk_es_lookup_asset",
        "splunk_es_lookup_identity",
        "splunk_es_query_threat_intel",
        # SentinelOne (7)
        "s1_list_threats",
        "s1_get_threat_timeline",
        "s1_list_cloud_alerts",
        "s1_list_agents",
        "s1_get_agent",
        "s1_list_activities",
        "s1_dv_query",
        # Recorded Future (8)
        "rf_search_alerts",
        "rf_get_alert",
        "rf_search_playbook_alerts",
        "rf_get_playbook_alert",
        "rf_lookup_ioc_or_cve",
        "rf_search_analyst_notes",
        "rf_soar_enrich",
        "rf_links_search",
        # Watchlists & OSINT (4)
        "rf_get_watchlists",
        "rf_get_watchlist_entities",
        "osint_enrich_target",
        "unified_research_target",
        # Local DB-First Tools (5+)
        "local_search_alerts_history",
        "local_lookup_ioc_sightings",
        "local_search_soc_knowledge",
        "local_lookup_entity_graph",
        "local_propose_query_strategy",
        "local_expand_tool_result",
    }
)

register_readonly_tool_names(READONLY_TOOL_NAMES)

_SPL_CMD_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)")
_SPL_CONT_PREDICATE_RE = re.compile(
    r"^(?:'[^']*'|[A-Za-z_][A-Za-z0-9_.*:-]*)\s*(?:!=|==|<=|>=|=|<|>)\s*(?:<STR>|'[^']*'|[^\s()]+)"
)
_SPL_CONT_BOOL_RE = re.compile(r"^(AND|OR|NOT)(?=$|[\s(\[])", re.IGNORECASE)
_SPL_CONT_OP_NUM_RE = re.compile(r"^(?:!=|==|<=|>=|[+\-*/%=<>]|\d+(?:\.\d+)?)")
_MAX_AUDIT_RESULT_CHARS = 16000


def _validate_spl_continuation(seg: str) -> tuple[bool, str]:
    """Validate non-empty tokens following a closing subsearch bracket ``]``."""
    pos = 0
    length = len(seg)
    while pos < length:
        while pos < length and seg[pos].isspace():
            pos += 1
        if pos >= length:
            break

        if seg.startswith("<STR>", pos):
            pos += 5
            continue

        if seg[pos] in "(),":
            pos += 1
            continue

        pred_match = _SPL_CONT_PREDICATE_RE.match(seg[pos:])
        if pred_match:
            pos += pred_match.end()
            continue

        bool_match = _SPL_CONT_BOOL_RE.match(seg[pos:])
        if bool_match:
            pos += bool_match.end()
            continue

        op_num_match = _SPL_CONT_OP_NUM_RE.match(seg[pos:])
        if op_num_match:
            pos += op_num_match.end()
            continue

        cmd_match = _SPL_CMD_RE.match(seg[pos:])
        if cmd_match:
            cmd = cmd_match.group(1).lower()
            if cmd in FORBIDDEN_SPL_COMMANDS:
                return (
                    False,
                    f"Forbidden SPL command '{cmd}' is not allowed in read-only mode.",
                )
            return (
                False,
                f"Unexpected SPL token '{cmd_match.group(1)}' after subsearch ']' without pipe '|'.",
            )

        return (
            False,
            "Unexpected syntax after subsearch ']' without pipe '|'.",
        )

    return True, "ok"


def validate_readonly_spl(spl: str) -> tuple[bool, str]:
    """Validate that an SPL query is syntactically balanced and strictly read-only.

    Uses a deterministic single-pass lexer that handles double-quoted string literals
    with backslash escapes, triple-backtick comments (`` ```...``` ``), subsearches
    (``[...]``), and pipes (``|``), while blocking backtick macros, semicolons, null
    bytes, unclosed delimiters, and all mutating/side-effect/network/script SPL
    commands. Single quotes (``'...'``) are checked for balance as field identifiers
    but do NOT suppress pipes, semicolons, or backtick macros, and do not allow
    embedded ``"`` or `` ``` `` to desynchronize quote/comment state.
    """
    if not isinstance(spl, str) or not spl.strip():
        return False, "SPL query must be a non-empty string."
    if "\x00" in spl:
        return False, "SPL query contains illegal null bytes."

    segments: list[tuple[str, str, str | None]] = []
    # Each entry: (segment_kind, segment_text, closing_delimiter)
    current_kind = "initial"
    current_buf: list[str] = []

    in_double_quote = False
    single_quote_open = False
    in_comment = False
    escaped = False
    bracket_depth = 0

    n = len(spl)
    i = 0
    while i < n:
        ch = spl[i]

        if in_comment:
            if spl.startswith("```", i):
                in_comment = False
                current_buf.append(" ")
                i += 3
                continue
            i += 1
            continue

        if in_double_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double_quote = False
                current_buf.append(" <STR> ")
            i += 1
            continue

        # Outside double quotes and comments (single quotes do NOT suppress delimiters)
        if not single_quote_open and spl.startswith("```", i):
            in_comment = True
            current_buf.append(" ")
            i += 3
            continue

        if ch == "`":
            return False, "Backtick macros are not permitted in read-only SPL searches."

        if ch == ";":
            return False, "Semicolons outside quotes are not permitted in read-only SPL searches."

        if not single_quote_open and ch == "\\" and i + 1 < n and spl[i + 1] in ("\\", '"'):
            current_buf.append(spl[i : i + 2])
            i += 2
            continue

        if ch == '"':
            if single_quote_open:
                current_buf.append(ch)
            else:
                in_double_quote = True
                escaped = False
            i += 1
            continue

        if ch == "'":
            single_quote_open = not single_quote_open
            current_buf.append(ch)
            i += 1
            continue

        if ch == "[":
            bracket_depth += 1
            segments.append((current_kind, "".join(current_buf), "["))
            current_kind = "subsearch"
            current_buf = []
            i += 1
            continue

        if ch == "]":
            if bracket_depth <= 0:
                return False, "Unbalanced closing ']' in SPL query."
            bracket_depth -= 1
            segments.append((current_kind, "".join(current_buf), "]"))
            current_kind = "continuation"
            current_buf = []
            i += 1
            continue

        if ch == "|":
            segments.append((current_kind, "".join(current_buf), "|"))
            current_kind = "pipe"
            current_buf = []
            i += 1
            continue

        current_buf.append(ch)
        i += 1

    if in_comment:
        return False, "Unclosed SPL triple-backtick comment."
    if in_double_quote or single_quote_open:
        return False, "Unclosed string literal in SPL query."
    if bracket_depth != 0:
        return False, "Unbalanced '[' subsearch bracket in SPL query."

    segments.append((current_kind, "".join(current_buf), None))

    for kind, raw_seg, next_delim in segments:
        seg = raw_seg.strip()
        if kind == "pipe":
            if not seg:
                return False, "Empty SPL pipe command is not allowed."
            match = _SPL_CMD_RE.match(seg)
            if not match:
                return False, "Invalid or quoted SPL command after pipe."
            cmd = match.group(1).lower()
            if cmd in FORBIDDEN_SPL_COMMANDS:
                return False, f"Forbidden SPL command '{cmd}' is not allowed in read-only mode."
        elif kind == "subsearch":
            if not seg:
                if next_delim == "|":
                    continue
                return False, "Empty SPL subsearch is not allowed."
            match = _SPL_CMD_RE.match(seg)
            if match:
                cmd = match.group(1).lower()
                if cmd in FORBIDDEN_SPL_COMMANDS:
                    return (
                        False,
                        f"Forbidden SPL command '{cmd}' is not allowed in read-only mode.",
                    )
        elif kind == "continuation":
            if not seg:
                continue
            cont_ok, cont_reason = _validate_spl_continuation(seg)
            if not cont_ok:
                return False, cont_reason
        elif kind == "initial":
            if not seg:
                continue
            match = _SPL_CMD_RE.match(seg)
            if match:
                cmd = match.group(1).lower()
                if cmd in FORBIDDEN_SPL_COMMANDS:
                    return (
                        False,
                        f"Forbidden SPL command '{cmd}' is not allowed in read-only mode.",
                    )

    return True, "ok"
