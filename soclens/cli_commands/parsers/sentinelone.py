"""CLI subparser definitions for SentinelOne (s1) commands."""

from __future__ import annotations

import argparse
from typing import Any

from soclens.connectors.sentinelone import (
    ANALYST_VERDICTS,
    CLOUD_ALERT_SCOPES,
    CLOUD_ALERT_SEVERITIES,
    EXCLUSION_ACTIONS,
    EXCLUSION_MODES,
    EXCLUSION_TYPES,
    INCIDENT_STATUSES,
    MAX_EXCLUSION_CLONE_RPS,
    MITIGATION_ACTIONS,
    OS_TYPES,
    PATH_EXCLUSION_TYPES,
    SITE_POLICY_SOURCES,
    SITE_SKUS,
    SITE_TYPES,
    SITE_USAGE_TYPES,
    USER_SCOPES,
)


def register_sentinelone_parsers(subparsers: Any) -> None:
    s1_parser = subparsers.add_parser(
        "s1",
        help="SentinelOne Management API v2.1 endpoint, threat, exclusion, and blocklist operations",
    )
    s1_parser.add_argument("--url", "--console-url", dest="s1_url", default=None, help="SentinelOne console URL")
    s1_parser.add_argument("--token", "--api-token", dest="s1_token", default=None, help="SentinelOne API token")
    s1_parser.add_argument("--account-id", dest="s1_account_id", default=None, help="Default SentinelOne account ID")
    s1_parser.add_argument("--site-id", dest="s1_site_id", default=None, help="Default SentinelOne site ID")
    s1_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
    s1_sub = s1_parser.add_subparsers(dest="s1_command")

    p_s1_status = s1_sub.add_parser("status", help="Check SentinelOne API connectivity and console info")
    p_s1_status.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_s1_agents = s1_sub.add_parser("agents", help="List or manage SentinelOne agents/endpoints")
    p_s1_agents.add_argument("--query", default=None, help="Free-text search query")
    p_s1_agents.add_argument("--computer-name", default=None, help="Filter by hostname substring")
    p_s1_agents.add_argument("--infected", action="store_true", default=None, help="Only infected endpoints")
    p_s1_agents.add_argument("--active", action="store_true", default=None, help="Only active endpoints")
    p_s1_agents.add_argument("--network-status", default=None, help="Filter by network status")
    p_s1_agents.add_argument("--os-type", default=None, choices=sorted(OS_TYPES), help="Filter by OS type")
    p_s1_agents.add_argument("--account-id", default=None, help="Filter by account ID(s)")
    p_s1_agents.add_argument("--site-id", default=None, help="Filter by site ID(s)")
    p_s1_agents.add_argument("--group-id", default=None, help="Filter by group ID(s)")
    p_s1_agents.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum agents to return (default: all; 0 for all)",
    )
    p_s1_agents.add_argument("--move-to-site", dest="move_to_site", default=None, help="Move --ids to target site ID (Admin)")
    p_s1_agents.add_argument("--decommission", action="store_true", default=False, help="Decommission --ids (Admin)")
    p_s1_agents.add_argument("--fetch-logs", action="store_true", default=False, help="Fetch diagnostic logs for --ids")
    p_s1_agents.add_argument("--ids", nargs="+", default=None, help="Agent ID(s) for flag-mode actions")
    p_s1_agents.add_argument("--yes", action="store_true", default=False, help="Approve agent action")
    p_s1_agents.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without executing")
    p_s1_agents.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
    agents_sub = p_s1_agents.add_subparsers(dest="agents_action")

    p_s1_ag_list = agents_sub.add_parser("list", help="List and filter SentinelOne agents")
    p_s1_ag_list.add_argument("--query", default=argparse.SUPPRESS, help="Free-text search query")
    p_s1_ag_list.add_argument("--computer-name", default=argparse.SUPPRESS, help="Filter by hostname substring")
    p_s1_ag_list.add_argument("--infected", action="store_true", default=argparse.SUPPRESS, help="Only infected endpoints")
    p_s1_ag_list.add_argument("--active", action="store_true", default=argparse.SUPPRESS, help="Only active endpoints")
    p_s1_ag_list.add_argument("--network-status", default=argparse.SUPPRESS, help="Filter by network status")
    p_s1_ag_list.add_argument("--os-type", default=argparse.SUPPRESS, choices=sorted(OS_TYPES), help="Filter by OS type")
    p_s1_ag_list.add_argument("--account-id", default=argparse.SUPPRESS, help="Filter by account ID(s)")
    p_s1_ag_list.add_argument("--site-id", default=argparse.SUPPRESS, help="Filter by site ID(s)")
    p_s1_ag_list.add_argument("--group-id", default=argparse.SUPPRESS, help="Filter by group ID(s)")
    p_s1_ag_list.add_argument(
        "--limit",
        type=int,
        default=argparse.SUPPRESS,
        help="Maximum agents to return (default: all; 0 for all)",
    )
    p_s1_ag_list.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_s1_ag_logs = agents_sub.add_parser("fetch-logs", help="Fetch diagnostic logs from endpoints")
    p_s1_ag_logs.add_argument("agent_ids", nargs="+", help="One or more SentinelOne agent IDs")
    p_s1_ag_logs.add_argument("--no-agent-logs", action="store_true", default=False, help="Exclude agent logs")
    p_s1_ag_logs.add_argument("--no-customer-logs", action="store_true", default=False, help="Exclude customer-facing logs")
    p_s1_ag_logs.add_argument("--platform-logs", action="store_true", default=False, help="Include platform logs")
    p_s1_ag_logs.add_argument("--yes", action="store_true", default=False, help="Approve log fetch")
    p_s1_ag_logs.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_s1_ag_logs.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_s1_ag_decomm = agents_sub.add_parser("decommission", help="Decommission offline/retired endpoints (Admin)")
    p_s1_ag_decomm.add_argument("agent_ids", nargs="+", help="One or more SentinelOne agent IDs")
    p_s1_ag_decomm.add_argument("--yes", action="store_true", default=False, help="Approve decommission")
    p_s1_ag_decomm.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_s1_ag_decomm.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_s1_ag_move = agents_sub.add_parser("move-to-site", help="Move endpoints to another site (Admin)")
    p_s1_ag_move.add_argument("agent_ids", nargs="+", help="One or more SentinelOne agent IDs")
    p_s1_ag_move.add_argument("--to-site", "--target-site", dest="target_site", required=True, help="Target site ID")
    p_s1_ag_move.add_argument("--yes", action="store_true", default=False, help="Approve move")
    p_s1_ag_move.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_s1_ag_move.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    for cmd_name, cmd_help in (
        ("isolate", "Network-isolate (disconnect) one or more SentinelOne endpoints"),
        ("reconnect", "Reconnect one or more isolated SentinelOne endpoints"),
        ("reboot", "Restart one or more SentinelOne endpoints"),
    ):
        p_act = s1_sub.add_parser(cmd_name, help=cmd_help)
        p_act.add_argument("agent_ids", nargs="+", help="One or more SentinelOne agent IDs")
        p_act.add_argument("--yes", action="store_true", default=False, help="Approve active response action")
        p_act.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without executing")
        p_act.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_s1_scan = s1_sub.add_parser("scan", help="Initiate or abort a full disk scan on endpoints")
    p_s1_scan.add_argument("agent_ids", nargs="+", help="One or more SentinelOne agent IDs")
    p_s1_scan.add_argument("--abort", action="store_true", default=False, help="Abort an in-progress scan")
    p_s1_scan.add_argument("--yes", action="store_true", default=False, help="Approve active response action")
    p_s1_scan.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without executing")
    p_s1_scan.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_s1_threats = s1_sub.add_parser("threats", help="List SentinelOne threats or fetch a threat timeline")
    p_s1_threats.add_argument("--query", default=None, help="Free-text search query")
    p_s1_threats.add_argument("--status", default=None, choices=sorted(INCIDENT_STATUSES), help="Incident status filter")
    p_s1_threats.add_argument("--verdict", default=None, choices=sorted(ANALYST_VERDICTS), help="Analyst verdict filter")
    p_s1_threats.add_argument("--computer-name", default=None, help="Filter by endpoint hostname")
    p_s1_threats.add_argument("--timeline", default=None, help="Fetch timeline events for a specific threat ID")
    p_s1_threats.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum threats to return (default: all; 0 for all)",
    )
    p_s1_threats.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_s1_triage = s1_sub.add_parser("triage", help="Update threat verdict, incident status, and/or add a note")
    p_s1_triage.add_argument("threat_ids", nargs="+", help="One or more SentinelOne threat IDs")
    p_s1_triage.add_argument("--verdict", default=None, choices=sorted(ANALYST_VERDICTS), help="Analyst verdict")
    p_s1_triage.add_argument("--status", default=None, choices=sorted(INCIDENT_STATUSES), help="Incident status")
    p_s1_triage.add_argument("--note", default=None, help="Optional analyst note to attach")
    p_s1_triage.add_argument("--yes", action="store_true", default=False, help="Approve threat triage mutation")
    p_s1_triage.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without executing")
    p_s1_triage.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_s1_mitigate = s1_sub.add_parser("mitigate", help="Execute a mitigation action on one or more threats")
    p_s1_mitigate.add_argument("threat_ids", nargs="+", help="One or more SentinelOne threat IDs")
    p_s1_mitigate.add_argument(
        "--action",
        required=True,
        choices=sorted(MITIGATION_ACTIONS),
        help="Mitigation action (kill, quarantine, remediate, rollback, un-quarantine)",
    )
    p_s1_mitigate.add_argument("--yes", action="store_true", default=False, help="Approve threat mitigation action")
    p_s1_mitigate.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without executing")
    p_s1_mitigate.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_s1_excl = s1_sub.add_parser("exclusions", help="List, manage, validate, or clone SentinelOne exclusions")
    p_s1_excl.add_argument("--create", action="store_true", default=False, help="Create a new exclusion (Admin)")
    p_s1_excl.add_argument("--delete", nargs="+", default=None, help="Delete one or more exclusion IDs (Admin)")
    p_s1_excl.add_argument("--type", dest="exclusion_type", default=None, choices=sorted(EXCLUSION_TYPES), help="Exclusion type")
    p_s1_excl.add_argument("--os-type", default="windows", choices=sorted(OS_TYPES), help="OS type")
    p_s1_excl.add_argument("--value", default=None, help="Exclusion value (path, hash, signer, etc.)")
    p_s1_excl.add_argument("--description", default="", help="Exclusion description")
    p_s1_excl.add_argument("--mode", default="suppress", choices=sorted(EXCLUSION_MODES), help="Exclusion mode (default: suppress)")
    p_s1_excl.add_argument("--path-exclusion-type", default=None, choices=sorted(PATH_EXCLUSION_TYPES), help="Path exclusion scope")
    p_s1_excl.add_argument("--actions", default=None, help=f"Comma-separated actions ({', '.join(sorted(EXCLUSION_ACTIONS))})")
    p_s1_excl.add_argument("--account-id", default=None, help="Account ID scope(s)")
    p_s1_excl.add_argument("--site-id", default=None, help="Site ID scope(s)")
    p_s1_excl.add_argument("--group-id", default=None, help="Group ID scope(s)")
    p_s1_excl.add_argument("--query", default=None, help="Filter listed exclusions by value substring")
    p_s1_excl.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum exclusions to return (default: all; 0 for all)",
    )
    p_s1_excl.add_argument("--yes", action="store_true", default=False, help="Approve create/delete mutation")
    p_s1_excl.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without executing")
    p_s1_excl.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
    excl_sub = p_s1_excl.add_subparsers(dest="exclusions_action")

    p_excl_list = excl_sub.add_parser("list", help="List SentinelOne exclusions")
    p_excl_list.add_argument("--type", dest="exclusion_type", default=argparse.SUPPRESS, choices=sorted(EXCLUSION_TYPES), help="Exclusion type")
    p_excl_list.add_argument("--os-type", dest="filter_os_type", default=None, help="Filter OS type(s)")
    p_excl_list.add_argument("--query", default=argparse.SUPPRESS, help="Filter by value substring")
    p_excl_list.add_argument("--account-id", default=argparse.SUPPRESS, help="Account ID scope(s)")
    p_excl_list.add_argument("--site-id", default=argparse.SUPPRESS, help="Site ID scope(s)")
    p_excl_list.add_argument("--group-id", default=argparse.SUPPRESS, help="Group ID scope(s)")
    p_excl_list.add_argument("--include-parents", action=argparse.BooleanOptionalAction, default=None, help="Include parent exclusions")
    p_excl_list.add_argument("--include-children", action=argparse.BooleanOptionalAction, default=None, help="Include child exclusions")
    p_excl_list.add_argument("--modes", default=None, help="Comma-separated modes filter")
    p_excl_list.add_argument("--scopes", default=None, help="Comma-separated scopes filter")
    p_excl_list.add_argument(
        "--limit",
        type=int,
        default=argparse.SUPPRESS,
        help="Maximum exclusions to return (default: all; 0 for all)",
    )
    p_excl_list.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_excl_create = excl_sub.add_parser("create", help="Create a scoped SentinelOne exclusion (Admin)")
    p_excl_create.add_argument("--type", dest="exclusion_type", required=True, choices=sorted(EXCLUSION_TYPES), help="Exclusion type")
    p_excl_create.add_argument("--os-type", default="windows", choices=sorted(OS_TYPES), help="OS type")
    p_excl_create.add_argument("--value", required=True, help="Exclusion value")
    p_excl_create.add_argument("--description", default="", help="Exclusion description")
    p_excl_create.add_argument("--mode", default="suppress", choices=sorted(EXCLUSION_MODES), help="Exclusion mode")
    p_excl_create.add_argument("--path-exclusion-type", default=None, choices=sorted(PATH_EXCLUSION_TYPES), help="Path exclusion type")
    p_excl_create.add_argument("--actions", default=None, help="Comma-separated exclusion actions")
    p_excl_create.add_argument("--account-id", default=None, help="Account ID scope(s)")
    p_excl_create.add_argument("--site-id", default=None, help="Site ID scope(s)")
    p_excl_create.add_argument("--group-id", default=None, help="Group ID scope(s)")
    p_excl_create.add_argument("--yes", action="store_true", default=False, help="Approve creation")
    p_excl_create.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_excl_create.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_excl_update = excl_sub.add_parser("update", help="Update an existing SentinelOne exclusion (Admin)")
    p_excl_update.add_argument("exclusion_id", help="Exclusion ID")
    p_excl_update.add_argument("--type", dest="exclusion_type", required=True, choices=sorted(EXCLUSION_TYPES), help="Exclusion type")
    p_excl_update.add_argument("--os-type", required=True, choices=sorted(OS_TYPES), help="OS type")
    p_excl_update.add_argument("--value", default=None, help="Updated value")
    p_excl_update.add_argument("--description", default=None, help="Updated description")
    p_excl_update.add_argument("--mode", default=None, choices=sorted(EXCLUSION_MODES), help="Updated mode")
    p_excl_update.add_argument("--path-exclusion-type", default=None, choices=sorted(PATH_EXCLUSION_TYPES), help="Updated path exclusion type")
    p_excl_update.add_argument("--actions", default=None, help="Updated comma-separated actions")
    p_excl_update.add_argument("--yes", action="store_true", default=False, help="Approve update")
    p_excl_update.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_excl_update.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_excl_delete = excl_sub.add_parser("delete", help="Delete one or more SentinelOne exclusions (Admin)")
    p_excl_delete.add_argument("ids", nargs="+", help="Exclusion ID(s) to delete")
    p_excl_delete.add_argument("--type", dest="exclusion_type", default=None, choices=sorted(EXCLUSION_TYPES), help="Exclusion type")
    p_excl_delete.add_argument("--yes", action="store_true", default=False, help="Approve deletion")
    p_excl_delete.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_excl_delete.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_excl_validate = excl_sub.add_parser("validate", help="Validate a SentinelOne exclusion before creation")
    p_excl_validate.add_argument("--type", dest="exclusion_type", required=True, choices=sorted(EXCLUSION_TYPES | {"hash"}), help="Exclusion type")
    p_excl_validate.add_argument("--os-type", default="windows", choices=sorted(OS_TYPES), help="OS type")
    p_excl_validate.add_argument("--value", required=True, help="Exclusion value")
    p_excl_validate.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_excl_clone = excl_sub.add_parser("clone", help="Clone site exclusions between sites with rate-limit pacing (Admin)")
    p_excl_clone.add_argument("--from-site", required=True, help="Source site ID")
    p_excl_clone.add_argument("--to-site", required=True, help="Target site ID")
    p_excl_clone.add_argument("--source-site-name", default=None, help="Source site label for provenance note")
    p_excl_clone.add_argument("--include-source-parents", action="store_true", default=False, help="Include inherited account/global source exclusions")
    p_excl_clone.add_argument("--rate-limit", type=float, default=MAX_EXCLUSION_CLONE_RPS, help="Max create requests/sec (capped at 15.0)")
    p_excl_clone.add_argument("--stop-on-error", action="store_true", default=False, help="Abort immediately on first failed exclusion")
    p_excl_clone.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Max exclusions to scan (default: all; 0 for all)",
    )
    p_excl_clone.add_argument("--yes", action="store_true", default=False, help="Approve exclusion cloning")
    p_excl_clone.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview diff without POSTing")
    p_excl_clone.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_s1_block = s1_sub.add_parser("blocklist", help="List, add, update, or remove SentinelOne SHA-1 blocklist entries")
    p_s1_block.add_argument("--add", dest="add_hash", default=None, help="SHA-1 hash to add to blocklist (Admin)")
    p_s1_block.add_argument("--remove", nargs="+", default=None, help="Blocklist entry ID(s) to remove (Admin)")
    p_s1_block.add_argument("--os-type", default="windows", choices=sorted(OS_TYPES), help="OS type")
    p_s1_block.add_argument("--description", default="", help="Blocklist entry description")
    p_s1_block.add_argument("--source", default="soclens", help="Blocklist entry source")
    p_s1_block.add_argument("--account-id", default=None, help="Account ID scope(s)")
    p_s1_block.add_argument("--site-id", default=None, help="Site ID scope(s)")
    p_s1_block.add_argument("--group-id", default=None, help="Group ID scope(s)")
    p_s1_block.add_argument("--query", default=None, help="Filter listed entries by hash substring")
    p_s1_block.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum entries to return (default: all; 0 for all)",
    )
    p_s1_block.add_argument("--yes", action="store_true", default=False, help="Approve add/remove mutation")
    p_s1_block.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without executing")
    p_s1_block.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
    block_sub = p_s1_block.add_subparsers(dest="blocklist_action")

    p_blk_list = block_sub.add_parser("list", help="List SHA-1 blocklist entries")
    p_blk_list.add_argument("--os-type", dest="filter_os_type", default=None, help="Filter OS type(s)")
    p_blk_list.add_argument("--account-id", default=argparse.SUPPRESS, help="Account ID scope(s)")
    p_blk_list.add_argument("--site-id", default=argparse.SUPPRESS, help="Site ID scope(s)")
    p_blk_list.add_argument("--query", default=argparse.SUPPRESS, help="Filter by hash substring")
    p_blk_list.add_argument(
        "--limit",
        type=int,
        default=argparse.SUPPRESS,
        help="Maximum entries to return (default: all; 0 for all)",
    )
    p_blk_list.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_blk_add = block_sub.add_parser("add", help="Add a SHA-1 hash to the blocklist (Admin)")
    p_blk_add.add_argument("sha1_hash", help="40-char SHA-1 hash")
    p_blk_add.add_argument("--os-type", default="windows", choices=sorted(OS_TYPES), help="OS type")
    p_blk_add.add_argument("--description", default="", help="Description")
    p_blk_add.add_argument("--source", default="soclens", help="Source")
    p_blk_add.add_argument("--account-id", default=None, help="Account ID scope(s)")
    p_blk_add.add_argument("--site-id", default=None, help="Site ID scope(s)")
    p_blk_add.add_argument("--group-id", default=None, help="Group ID scope(s)")
    p_blk_add.add_argument("--yes", action="store_true", default=False, help="Approve mutation")
    p_blk_add.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_blk_add.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_blk_upd = block_sub.add_parser("update", help="Update a blocklist entry (Admin)")
    p_blk_upd.add_argument("entry_id", help="Blocklist entry ID")
    p_blk_upd.add_argument("--sha1", required=True, help="40-char SHA-1 hash")
    p_blk_upd.add_argument("--os-type", default="windows", choices=sorted(OS_TYPES), help="OS type")
    p_blk_upd.add_argument("--description", default="", help="Description")
    p_blk_upd.add_argument("--source", default="soclens", help="Source")
    p_blk_upd.add_argument("--account-id", default=None, help="Account ID scope(s)")
    p_blk_upd.add_argument("--site-id", default=None, help="Site ID scope(s)")
    p_blk_upd.add_argument("--group-id", default=None, help="Group ID scope(s)")
    p_blk_upd.add_argument("--yes", action="store_true", default=False, help="Approve mutation")
    p_blk_upd.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_blk_upd.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_blk_rem = block_sub.add_parser("remove", help="Remove blocklist entry ID(s) (Admin)")
    p_blk_rem.add_argument("ids", nargs="+", help="Blocklist entry ID(s)")
    p_blk_rem.add_argument("--yes", action="store_true", default=False, help="Approve mutation")
    p_blk_rem.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_blk_rem.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_s1_sites = s1_sub.add_parser("sites", help="List or administer SentinelOne sites, accounts, and groups")
    p_s1_sites.add_argument("--accounts", action="store_true", default=False, help="List accounts instead of sites")
    p_s1_sites.add_argument("--groups", action="store_true", default=False, help="List groups instead of sites")
    p_s1_sites.add_argument("--tier", default=None, help="Filter sites by resolved service tier (e.g. MDR, MSSP, Other)")
    p_s1_sites.add_argument("--query", default=None, help="Search query")
    p_s1_sites.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum items to return (default: all; 0 for all)",
    )
    p_s1_sites.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
    sites_sub = p_s1_sites.add_subparsers(dest="sites_action")

    p_site_list = sites_sub.add_parser("list", help="List SentinelOne sites, accounts, or groups")
    p_site_list.add_argument("--accounts", action="store_true", default=argparse.SUPPRESS, help="List accounts")
    p_site_list.add_argument("--groups", action="store_true", default=argparse.SUPPRESS, help="List groups")
    p_site_list.add_argument("--account-id", default=None, help="Filter sites/groups by account ID(s)")
    p_site_list.add_argument("--site-id", default=None, help="Filter groups by site ID(s)")
    p_site_list.add_argument("--tier", default=argparse.SUPPRESS, help="Filter sites by tier")
    p_site_list.add_argument("--query", default=argparse.SUPPRESS, help="Search query")
    p_site_list.add_argument(
        "--limit",
        type=int,
        default=argparse.SUPPRESS,
        help="Maximum items to return (default: all; 0 for all)",
    )
    p_site_list.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_site_create = sites_sub.add_parser("create", help="Create a new SentinelOne site (Admin)")
    p_site_create.add_argument("--name", required=True, help="Site name")
    p_site_create.add_argument("--account-id", default=None, help="Parent account ID")
    p_site_create.add_argument("--site-type", default="Paid", choices=sorted(SITE_TYPES), help="Site type")
    p_site_create.add_argument("--licenses", "--total-licenses", dest="total_licenses", type=int, default=None, help="Total licenses")
    p_site_create.add_argument("--unlimited-licenses", action="store_true", default=None, help="Unlimited licenses")
    p_site_create.add_argument("--no-unlimited-expiration", action="store_true", default=False, help="Require explicit expiration date")
    p_site_create.add_argument("--expiration", default=None, help="Expiration timestamp (ISO 8601)")
    p_site_create.add_argument("--inherit-account-expiration", action=argparse.BooleanOptionalAction, default=None, help="Inherit account expiration")
    p_site_create.add_argument("--sku", default=None, choices=sorted(SITE_SKUS), help="Site SKU")
    p_site_create.add_argument("--suite", default=None, choices=sorted(SITE_SKUS), help="Site suite")
    p_site_create.add_argument("--description", default="", help="Site description")
    p_site_create.add_argument("--no-inherits", action="store_true", default=False, help="Do not inherit parent policy")
    p_site_create.add_argument("--usage-type", default=None, choices=sorted(SITE_USAGE_TYPES), help="Usage type")
    p_site_create.add_argument("--external-id", default=None, help="External/CRM tenant ID")
    p_site_create.add_argument("--policy-json", default=None, help="Custom policy JSON or file path")
    p_site_create.add_argument("--copy-policy-from", default=None, help="Source site ID to copy policy from")
    p_site_create.add_argument("--clone-exclusions-from", default=None, help="Source site ID to clone exclusions from")
    p_site_create.add_argument("--yes", action="store_true", default=False, help="Approve site creation")
    p_site_create.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_site_create.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_site_edit = sites_sub.add_parser("edit", help="Edit an existing SentinelOne site (Admin)")
    p_site_edit.add_argument("site_id", help="Target site ID")
    p_site_edit.add_argument("--name", default=None, help="New site name")
    p_site_edit.add_argument("--site-type", default=None, choices=sorted(SITE_TYPES), help="Site type")
    p_site_edit.add_argument("--licenses", "--total-licenses", dest="total_licenses", type=int, default=None, help="Total licenses")
    p_site_edit.add_argument("--unlimited-licenses", action=argparse.BooleanOptionalAction, default=None, help="Unlimited licenses")
    p_site_edit.add_argument("--unlimited-expiration", action=argparse.BooleanOptionalAction, default=None, help="Unlimited expiration")
    p_site_edit.add_argument("--expiration", default=None, help="Expiration timestamp")
    p_site_edit.add_argument("--inherit-account-expiration", action=argparse.BooleanOptionalAction, default=None, help="Inherit account expiration")
    p_site_edit.add_argument("--sku", default=None, choices=sorted(SITE_SKUS), help="Site SKU")
    p_site_edit.add_argument("--description", default=None, help="Description")
    p_site_edit.add_argument("--usage-type", default=None, choices=sorted(SITE_USAGE_TYPES), help="Usage type")
    p_site_edit.add_argument("--external-id", default=None, help="External ID")
    p_site_edit.add_argument("--policy-json", default=None, help="Policy JSON or file path")
    p_site_edit.add_argument("--yes", action="store_true", default=False, help="Approve site update")
    p_site_edit.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_site_edit.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_site_dup = sites_sub.add_parser("duplicate", help="Duplicate an existing SentinelOne site (Admin)")
    p_site_dup.add_argument("source_site_id", help="Numeric source site ID")
    p_site_dup.add_argument("--name", required=True, help="New site name")
    p_site_dup.add_argument("--policy-source", default="copy_source_site", choices=sorted(SITE_POLICY_SOURCES), help="Policy source")
    p_site_dup.add_argument("--copy-users", action="store_true", default=False, help="Copy site users")
    p_site_dup.add_argument("--licenses", "--total-licenses", dest="total_licenses", type=int, default=None, help="Total licenses")
    p_site_dup.add_argument("--unlimited-licenses", action=argparse.BooleanOptionalAction, default=None, help="Unlimited licenses")
    p_site_dup.add_argument("--policy-json", default=None, help="Custom policy JSON or file path")
    p_site_dup.add_argument("--yes", action="store_true", default=False, help="Approve site duplication")
    p_site_dup.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_site_dup.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_site_expire = sites_sub.add_parser("expire", help="Expire a SentinelOne site immediately (Admin)")
    p_site_expire.add_argument("site_id", help="Target site ID")
    p_site_expire.add_argument("--yes", action="store_true", default=False, help="Approve expiration")
    p_site_expire.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_site_expire.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_site_react = sites_sub.add_parser("reactivate", help="Reactivate an expired SentinelOne site (Admin)")
    p_site_react.add_argument("site_id", help="Target site ID")
    p_site_react.add_argument("--unlimited", action=argparse.BooleanOptionalAction, default=True, help="Set unlimited expiration")
    p_site_react.add_argument("--expiration", default=None, help="Optional expiration timestamp")
    p_site_react.add_argument("--yes", action="store_true", default=False, help="Approve reactivation")
    p_site_react.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_site_react.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_site_rot = sites_sub.add_parser("rotate-token", help="Rotate a site registration token (Admin)")
    p_site_rot.add_argument("site_id", help="Target site ID")
    p_site_rot.add_argument("--yes", action="store_true", default=False, help="Approve token rotation")
    p_site_rot.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_site_rot.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_site_regen = sites_sub.add_parser("regenerate-key", help="Regenerate a site registration key (Admin)")
    p_site_regen.add_argument("site_id", help="Target site ID")
    p_site_regen.add_argument("--yes", action="store_true", default=False, help="Approve key regeneration")
    p_site_regen.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_site_regen.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_site_pol = sites_sub.add_parser("policy", help="Inspect, update, or revert a site policy")
    site_pol_sub = p_site_pol.add_subparsers(dest="policy_action")
    p_site_pol_get = site_pol_sub.add_parser("get", help="Fetch site policy")
    p_site_pol_get.add_argument("site_id", help="Site ID")
    p_site_pol_get.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_site_pol_upd = site_pol_sub.add_parser("update", help="Update site policy (Admin)")
    p_site_pol_upd.add_argument("site_id", help="Site ID")
    p_site_pol_upd.add_argument("--policy-json", required=True, help="Policy JSON string or file path")
    p_site_pol_upd.add_argument("--yes", action="store_true", default=False, help="Approve policy update")
    p_site_pol_upd.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_site_pol_upd.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_site_pol_rev = site_pol_sub.add_parser("revert", help="Revert site policy to parent account (Admin)")
    p_site_pol_rev.add_argument("site_id", help="Site ID")
    p_site_pol_rev.add_argument("--yes", action="store_true", default=False, help="Approve policy revert")
    p_site_pol_rev.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_site_pol_rev.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_site_del = sites_sub.add_parser("delete", help="Delete a SentinelOne site (Admin + exact --confirm-name)")
    p_site_del.add_argument("site_id", help="Target site ID")
    p_site_del.add_argument("--confirm-name", default=None, help="Exact site name required for confirmation")
    p_site_del.add_argument("--yes", action="store_true", default=False, help="Approve site deletion")
    p_site_del.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_site_del.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_s1_users = s1_sub.add_parser("users", help="List and administer SentinelOne console users")
    p_s1_users.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
    users_sub = p_s1_users.add_subparsers(dest="users_action")

    p_usr_list = users_sub.add_parser("list", help="List SentinelOne console users")
    p_usr_list.add_argument("--query", default=None, help="Search query")
    p_usr_list.add_argument("--email", default=None, help="Filter by email")
    p_usr_list.add_argument("--name", "--full-name", dest="full_name", default=None, help="Filter by full name")
    p_usr_list.add_argument("--account-id", default=None, help="Filter by account ID(s)")
    p_usr_list.add_argument("--site-id", default=None, help="Filter by site ID(s)")
    p_usr_list.add_argument("--role-id", default=None, help="Filter by role ID(s)")
    p_usr_list.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum users to return (default: all; 0 for all)",
    )
    p_usr_list.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_usr_create = users_sub.add_parser("create", help="Create a SentinelOne console user (Admin)")
    p_usr_create.add_argument("--email", required=True, help="User email address")
    p_usr_create.add_argument("--name", "--full-name", dest="full_name", required=True, help="User full name")
    p_usr_create.add_argument("--scope", default=None, choices=sorted(USER_SCOPES), help="RBAC scope (tenant, account, site)")
    p_usr_create.add_argument("--site-id", default=None, help="Target site ID(s)")
    p_usr_create.add_argument("--account-id", default=None, help="Target account ID(s)")
    p_usr_create.add_argument("--role-id", default=None, help="RBAC role ID")
    p_usr_create.add_argument("--role-name", default=None, help="RBAC role name")
    p_usr_create.add_argument("--scope-roles-json", default=None, help="Raw scopeRoles JSON array")
    p_usr_create.add_argument("--clone-from", default=None, help="Source user ID to clone RBAC permissions from")
    p_usr_create.add_argument("--password", default=None, help="Optional initial password")
    p_usr_create.add_argument("--two-fa", action=argparse.BooleanOptionalAction, default=None, help="Enable/disable 2FA")
    p_usr_create.add_argument("--allow-remote-shell", action=argparse.BooleanOptionalAction, default=None, help="Allow remote shell")
    p_usr_create.add_argument("--yes", action="store_true", default=False, help="Approve user creation")
    p_usr_create.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_usr_create.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_usr_edit = users_sub.add_parser("edit", help="Edit an existing SentinelOne console user (Admin)")
    p_usr_edit.add_argument("user_id", help="Target user ID")
    p_usr_edit.add_argument("--scope", default=None, choices=sorted(USER_SCOPES), help="RBAC scope")
    p_usr_edit.add_argument("--site-id", default=None, help="Target site ID(s)")
    p_usr_edit.add_argument("--account-id", default=None, help="Target account ID(s)")
    p_usr_edit.add_argument("--role-id", default=None, help="RBAC role ID")
    p_usr_edit.add_argument("--role-name", default=None, help="RBAC role name")
    p_usr_edit.add_argument("--scope-roles-json", default=None, help="Raw scopeRoles JSON array")
    p_usr_edit.add_argument("--name", "--full-name", dest="full_name", default=None, help="Updated full name")
    p_usr_edit.add_argument("--email", default=None, help="Updated email")
    p_usr_edit.add_argument("--two-fa", action=argparse.BooleanOptionalAction, default=None, help="Enable/disable 2FA")
    p_usr_edit.add_argument("--can-generate-token", action=argparse.BooleanOptionalAction, default=None, help="Allow API token generation")
    p_usr_edit.add_argument("--yes", action="store_true", default=False, help="Approve user update")
    p_usr_edit.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_usr_edit.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_usr_clone = users_sub.add_parser("clone", help="Clone RBAC permissions from an existing user (Admin)")
    p_usr_clone.add_argument("source_user_id", help="Source user ID")
    p_usr_clone.add_argument("--target-user", default=None, help="Existing target user ID to update")
    p_usr_clone.add_argument("--email", default=None, help="Email for newly created user")
    p_usr_clone.add_argument("--name", "--full-name", dest="full_name", default=None, help="Full name for newly created user")
    p_usr_clone.add_argument("--to-site", action="append", default=None, help="Target site ID(s) to re-scope cloned roles")
    p_usr_clone.add_argument("--service-user", action="store_true", default=False, help="Source ID is a service user")
    p_usr_clone.add_argument("--yes", action="store_true", default=False, help="Approve cloning mutation")
    p_usr_clone.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_usr_clone.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_usr_rpw = users_sub.add_parser("reset-password", help="Send password reset email(s) (Admin)")
    p_usr_rpw.add_argument("user_ids", nargs="+", help="User ID(s)")
    p_usr_rpw.add_argument("--yes", action="store_true", default=False, help="Approve action")
    p_usr_rpw.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_usr_rpw.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_usr_r2fa = users_sub.add_parser("reset-2fa", help="Reset or delete 2FA for user(s) (Admin)")
    p_usr_r2fa.add_argument("user_ids", nargs="+", help="User ID(s)")
    p_usr_r2fa.add_argument("--enroll", action="store_true", default=False, help="Trigger 2FA re-enrollment")
    p_usr_r2fa.add_argument("--delete-2fa", action="store_true", default=False, help="Delete 2FA configuration")
    p_usr_r2fa.add_argument("--yes", action="store_true", default=False, help="Approve action")
    p_usr_r2fa.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_usr_r2fa.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_usr_logout = users_sub.add_parser("logout", help="Log out current SentinelOne API user session (Admin)")
    p_usr_logout.add_argument("--yes", action="store_true", default=False, help="Approve logout")
    p_usr_logout.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_usr_logout.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_usr_del = users_sub.add_parser("delete", help="Delete one or more SentinelOne console users (Admin)")
    p_usr_del.add_argument("user_ids", nargs="+", help="User ID(s)")
    p_usr_del.add_argument("--yes", action="store_true", default=False, help="Approve deletion")
    p_usr_del.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_usr_del.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_s1_su = s1_sub.add_parser("service-users", help="List and administer SentinelOne service users")
    p_s1_su.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
    su_sub = p_s1_su.add_subparsers(dest="service_users_action")

    p_su_list = su_sub.add_parser("list", help="List SentinelOne service users")
    p_su_list.add_argument("--query", default=None, help="Search query")
    p_su_list.add_argument("--account-id", default=None, help="Filter by account ID(s)")
    p_su_list.add_argument("--site-id", default=None, help="Filter by site ID(s)")
    p_su_list.add_argument("--role-id", default=None, help="Filter by role ID(s)")
    p_su_list.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum service users to return (default: all; 0 for all)",
    )
    p_su_list.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_su_create = su_sub.add_parser("create", help="Create a SentinelOne service user (Admin)")
    p_su_create.add_argument("--name", required=True, help="Service user name")
    p_su_create.add_argument("--expiration-date", required=True, help="Token expiration date (YYYY-MM-DD or ISO 8601)")
    p_su_create.add_argument("--scope", default=None, choices=sorted(USER_SCOPES), help="RBAC scope")
    p_su_create.add_argument("--site-id", default=None, help="Target site ID(s)")
    p_su_create.add_argument("--account-id", default=None, help="Target account ID(s)")
    p_su_create.add_argument("--role-id", default=None, help="RBAC role ID")
    p_su_create.add_argument("--role-name", default=None, help="RBAC role name")
    p_su_create.add_argument("--scope-roles-json", default=None, help="Raw scopeRoles JSON array")
    p_su_create.add_argument("--description", default=None, help="Optional description")
    p_su_create.add_argument("--force-legacy", action=argparse.BooleanOptionalAction, default=None, help="Use legacy token format")
    p_su_create.add_argument("--yes", action="store_true", default=False, help="Approve creation")
    p_su_create.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_su_create.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_su_edit = su_sub.add_parser("edit", help="Update a SentinelOne service user (Admin)")
    p_su_edit.add_argument("service_user_id", help="Service user ID")
    p_su_edit.add_argument("--description", default=None, help="Updated description")
    p_su_edit.add_argument("--scope", default=None, choices=sorted(USER_SCOPES), help="Updated scope")
    p_su_edit.add_argument("--site-id", default=None, help="Target site ID(s)")
    p_su_edit.add_argument("--account-id", default=None, help="Target account ID(s)")
    p_su_edit.add_argument("--role-id", default=None, help="RBAC role ID")
    p_su_edit.add_argument("--role-name", default=None, help="RBAC role name")
    p_su_edit.add_argument("--scope-roles-json", default=None, help="Raw scopeRoles JSON array")
    p_su_edit.add_argument("--yes", action="store_true", default=False, help="Approve update")
    p_su_edit.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_su_edit.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_su_del = su_sub.add_parser("delete", help="Delete one or more SentinelOne service users (Admin)")
    p_su_del.add_argument("service_user_ids", nargs="+", help="Service user ID(s)")
    p_su_del.add_argument("--yes", action="store_true", default=False, help="Approve deletion")
    p_su_del.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_su_del.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_su_tok = su_sub.add_parser("token", help="Generate a new API token for a service user (Admin)")
    p_su_tok.add_argument("service_user_id", help="Service user ID")
    p_su_tok.add_argument("--expiration-date", required=True, help="Expiration date (YYYY-MM-DD or ISO 8601)")
    p_su_tok.add_argument("--yes", action="store_true", default=False, help="Approve token generation")
    p_su_tok.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_su_tok.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_s1_roles = s1_sub.add_parser("roles", help="List SentinelOne RBAC roles")
    p_s1_roles.add_argument("--account-id", default=None, help="Filter by account ID(s)")
    p_s1_roles.add_argument("--site-id", default=None, help="Filter by site ID(s)")
    p_s1_roles.add_argument("--group-id", default=None, help="Filter by group ID(s)")
    p_s1_roles.add_argument("--include-parents", action=argparse.BooleanOptionalAction, default=None, help="Include parent roles")
    p_s1_roles.add_argument("--include-children", action=argparse.BooleanOptionalAction, default=None, help="Include child roles")
    p_s1_roles.add_argument("--predefined-role", action=argparse.BooleanOptionalAction, default=None, help="Filter predefined roles")
    p_s1_roles.add_argument("--name", default=None, help="Filter by exact role name")
    p_s1_roles.add_argument("--query", default=None, help="Search query")
    p_s1_roles.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum roles to return (default: all; 0 for all)",
    )
    p_s1_roles.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
    roles_sub = p_s1_roles.add_subparsers(dest="roles_action")
    p_roles_list = roles_sub.add_parser("list", help="List SentinelOne RBAC roles")
    p_roles_list.add_argument("--account-id", default=argparse.SUPPRESS, help="Filter by account ID(s)")
    p_roles_list.add_argument("--site-id", default=argparse.SUPPRESS, help="Filter by site ID(s)")
    p_roles_list.add_argument("--group-id", default=argparse.SUPPRESS, help="Filter by group ID(s)")
    p_roles_list.add_argument("--include-parents", action=argparse.BooleanOptionalAction, default=argparse.SUPPRESS, help="Include parent roles")
    p_roles_list.add_argument("--include-children", action=argparse.BooleanOptionalAction, default=argparse.SUPPRESS, help="Include child roles")
    p_roles_list.add_argument("--predefined-role", action=argparse.BooleanOptionalAction, default=argparse.SUPPRESS, help="Filter predefined roles")
    p_roles_list.add_argument("--name", default=argparse.SUPPRESS, help="Filter by role name")
    p_roles_list.add_argument("--query", default=argparse.SUPPRESS, help="Search query")
    p_roles_list.add_argument(
        "--limit",
        type=int,
        default=argparse.SUPPRESS,
        help="Maximum roles (default: all; 0 for all)",
    )
    p_roles_list.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_s1_ca = s1_sub.add_parser("cloud-alerts", help="List and triage SentinelOne Cloud/STAR detection alerts")
    p_s1_ca.add_argument("--query", default=None, help="Search query")
    p_s1_ca.add_argument("--status", default=None, help=f"Incident status ({', '.join(sorted(INCIDENT_STATUSES))})")
    p_s1_ca.add_argument("--verdict", default=None, help=f"Analyst verdict ({', '.join(sorted(ANALYST_VERDICTS))})")
    p_s1_ca.add_argument("--severity", default=None, help=f"Severity ({', '.join(sorted(CLOUD_ALERT_SEVERITIES))})")
    p_s1_ca.add_argument("--scope", default=None, help=f"Scope ({', '.join(sorted(CLOUD_ALERT_SCOPES))})")
    p_s1_ca.add_argument("--os-type", default=None, help="Filter OS type(s)")
    p_s1_ca.add_argument("--rule-name", default=None, help="Filter by rule name substring")
    p_s1_ca.add_argument("--computer-name", default=None, help="Filter by agent hostname")
    p_s1_ca.add_argument("--sha1", default=None, help="Filter by process SHA-1")
    p_s1_ca.add_argument("--account-id", default=None, help="Account ID(s)")
    p_s1_ca.add_argument("--site-id", default=None, help="Site ID(s)")
    p_s1_ca.add_argument("--group-id", default=None, help="Group ID(s)")
    p_s1_ca.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum alerts to return (default: all; 0 for all)",
    )
    p_s1_ca.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
    ca_sub = p_s1_ca.add_subparsers(dest="cloud_alerts_action")

    p_ca_list = ca_sub.add_parser("list", help="List SentinelOne Cloud/STAR alerts")
    p_ca_list.add_argument("--query", default=argparse.SUPPRESS, help="Search query")
    p_ca_list.add_argument("--status", default=argparse.SUPPRESS, help="Incident status filter")
    p_ca_list.add_argument("--verdict", default=argparse.SUPPRESS, help="Analyst verdict filter")
    p_ca_list.add_argument("--severity", default=argparse.SUPPRESS, help="Severity filter")
    p_ca_list.add_argument("--scope", default=argparse.SUPPRESS, help="Scope filter")
    p_ca_list.add_argument("--os-type", default=argparse.SUPPRESS, help="OS type filter")
    p_ca_list.add_argument("--rule-name", default=argparse.SUPPRESS, help="Rule name substring")
    p_ca_list.add_argument("--computer-name", default=argparse.SUPPRESS, help="Agent hostname")
    p_ca_list.add_argument("--sha1", default=argparse.SUPPRESS, help="Process SHA-1")
    p_ca_list.add_argument("--account-id", default=argparse.SUPPRESS, help="Account ID(s)")
    p_ca_list.add_argument("--site-id", default=argparse.SUPPRESS, help="Site ID(s)")
    p_ca_list.add_argument("--group-id", default=argparse.SUPPRESS, help="Group ID(s)")
    p_ca_list.add_argument(
        "--limit",
        type=int,
        default=argparse.SUPPRESS,
        help="Maximum alerts (default: all; 0 for all)",
    )
    p_ca_list.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_ca_verd = ca_sub.add_parser("verdict", help="Update analyst verdict on Cloud/STAR alert(s)")
    p_ca_verd.add_argument("alert_ids", nargs="+", help="Alert ID(s)")
    p_ca_verd.add_argument("--verdict", required=True, choices=sorted(ANALYST_VERDICTS), help="Analyst verdict")
    p_ca_verd.add_argument("--yes", action="store_true", default=False, help="Approve update")
    p_ca_verd.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_ca_verd.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_ca_stat = ca_sub.add_parser("incident-status", help="Update incident status on Cloud/STAR alert(s)")
    p_ca_stat.add_argument("alert_ids", nargs="+", help="Alert ID(s)")
    p_ca_stat.add_argument("--status", required=True, choices=sorted(INCIDENT_STATUSES), help="Incident status")
    p_ca_stat.add_argument("--yes", action="store_true", default=False, help="Approve update")
    p_ca_stat.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    p_ca_stat.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_s1_act = s1_sub.add_parser("activities", help="List SentinelOne audit/activity logs")
    p_s1_act.add_argument("--agent-id", default=None, help="Filter by agent ID")
    p_s1_act.add_argument("--threat-id", default=None, help="Filter by threat ID")
    p_s1_act.add_argument("--query", default=None, help="Filter by description substring")
    p_s1_act.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Maximum activities to return (default: all; 0 for all)",
    )
    p_s1_act.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    # 7. AI Analyst / Local LLM, Gemini API & Microsoft Copilot subcommand
