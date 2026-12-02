"""CLI subparser definitions for sigma, validate, and splunk commands."""

from __future__ import annotations

import argparse
from typing import Any

from soclens.connectors.splunk_es import (
    MC_FINDING_STATUSES,
    NOTABLE_STATUS_MAP,
    NOTABLE_URGENCIES,
    THREAT_INTEL_COLLECTIONS,
)
from soclens.intel_engines.sigma import (
    SIGMA_OUTPUT_FORMATS,
    SIGMA_PIPELINES,
)


def register_splunk_sigma_parsers(subparsers: Any) -> None:
    sig_parser = subparsers.add_parser("sigma", help="Search and convert Recorded Future Sigma rules to Splunk stanzas")
    sig_parser.add_argument("query", nargs="?", default=None, help="Optional search query to run immediately")
    sig_parser.add_argument("--refresh", action="store_true", help="Force refresh cached rules from Recorded Future API")
    sig_parser.add_argument("--export", action="store_true", help="Generate Splunk savedsearches.conf stanzas from rules")
    sig_parser.add_argument("--days", type=int, default=None, help="Process rules updated in the last N days")
    sig_parser.add_argument("--output", type=str, default="savedsearches.conf", help="Output file path (default: savedsearches.conf)")
    sig_parser.add_argument(
        "--mode", type=str, choices=["overwrite", "append"], default="overwrite", help="Output write mode (default: overwrite)"
    )
    sig_parser.add_argument("--cron-schedule", type=str, default="0 * * * *", help="Cron schedule for stanzas")
    sig_parser.add_argument("--earliest-time", type=str, default="-70m", help="Dispatch earliest time (default: -70m)")
    sig_parser.add_argument("--latest-time", type=str, default="-10m", help="Dispatch latest time (default: -10m)")
    sig_parser.add_argument("--suppress-period", type=str, default="86400s", help="Throttling suppression period")
    sig_parser.add_argument("--suppress-fields", type=str, default=None, help="Override throttling suppress fields")
    sig_parser.add_argument("--table-fields", type=str, default=None, help="Override trailing table fields")
    sig_parser.add_argument(
        "--index",
        dest="index_override",
        type=str,
        default=None,
        help="Global custom Splunk index override (supports comma-separated multi-index)",
    )
    sig_parser.add_argument(
        "--index-map",
        action="append",
        default=None,
        help="Custom logsource=index mapping (e.g. windows=win_sec,aws=cloud_aws or JSON; repeatable)",
    )
    sig_parser.add_argument(
        "--default-index",
        type=str,
        default=None,
        help="Fallback Splunk index for unmapped logsources (replaces '*')",
    )
    sig_parser.add_argument(
        "--custom-table-fields",
        "--extra-table-fields",
        dest="custom_table_fields",
        type=str,
        default=None,
        help="Custom fields appended to trailing '| table' while keeping logsource defaults",
    )
    sig_parser.add_argument(
        "--table-fields-map",
        action="append",
        default=None,
        help="Per-logsource table field mapping (e.g. 'windows=_time host User org_id'; repeatable)",
    )
    sig_parser.add_argument(
        "--custom-suppress-fields",
        type=str,
        default=None,
        help="Custom fields added to alert.suppress.fields",
    )
    sig_parser.add_argument(
        "--suppress-fields-map",
        action="append",
        default=None,
        help="Per-logsource suppression field mapping (repeatable)",
    )
    sig_parser.add_argument(
        "--field-map",
        action="append",
        default=None,
        help="Sigma-to-Splunk field rename mapping (e.g. CommandLine=process,User=user; repeatable)",
    )
    sig_parser.add_argument(
        "--sourcetype-map",
        action="append",
        default=None,
        help="Per-logsource Splunk sourcetype mapping (e.g. windows:security=WinEventLog:Security; repeatable)",
    )
    sig_parser.add_argument(
        "--pipeline",
        choices=list(SIGMA_PIPELINES),
        default=None,
        help="pySigma Splunk processing pipeline (default: splunk_windows)",
    )
    sig_parser.add_argument(
        "--pipeline-file",
        type=str,
        default=None,
        help="Path to a custom pySigma YAML processing pipeline file",
    )
    sig_parser.add_argument(
        "--output-format",
        choices=list(SIGMA_OUTPUT_FORMATS),
        default=None,
        help="pySigma Splunk output format (default or data_model)",
    )
    sig_parser.add_argument(
        "--sigma-config",
        type=str,
        default=None,
        help="Path to JSON or YAML Sigma conversion configuration profile",
    )
    sig_parser.add_argument(
        "--no-split",
        action="store_true",
        default=False,
        help="Write all stanzas into the single --output file instead of splitting by index",
    )
    sig_parser.add_argument(
        "--no-rule-fields",
        action="store_true",
        default=False,
        help="Do not auto-merge Sigma YAML 'fields:' entries into '| table'",
    )
    sig_parser.add_argument(
        "--convert-file",
        action="append",
        default=None,
        help="Convert local Sigma YAML rule file(s) offline without Recorded Future API access",
    )
    sig_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    # 4. Validate subcommand
    val_parser = subparsers.add_parser("validate", help="Validate savedsearches.conf stanzas against Splunk REST API")
    val_parser.add_argument(
        "--input", type=str, default="savedsearches.conf", help="Saved searches input file path or glob pattern"
    )
    val_parser.add_argument("--earliest", type=str, default="-7d", help="Earliest lookback period (default: -7d)")
    val_parser.add_argument("--latest", type=str, default="now", help="Latest boundary (default: now)")
    val_parser.add_argument("--concurrency", type=int, default=5, help="Max concurrent search jobs (default: 5)")
    val_parser.add_argument("--timeout", type=int, default=180, help="Search job timeout in seconds (default: 180)")
    val_parser.add_argument("--host", type=str, default=None, help="Splunk Host URL")
    val_parser.add_argument("--token", type=str, default=None, help="Splunk Bearer Token")
    val_parser.add_argument("--username", type=str, default=None, help="Splunk Basic Auth Username")
    val_parser.add_argument("--password", type=str, default=None, help="Splunk Basic Auth Password")
    val_parser.add_argument(
        "--app",
        type=str,
        default=None,
        help="Splunk app namespace (default: SPLUNK_APP or SplunkEnterpriseSecuritySuite)",
    )
    val_parser.add_argument("--verify-ssl", action="store_true", help="Verify SSL certificates (default: False)")
    val_parser.add_argument(
        "--output", type=str, default="validation_results.json", help="Output validation report JSON"
    )
    val_parser.add_argument(
        "--dry-run",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Parse configurations without running searches",
    )
    val_parser.add_argument("--background", action="store_true", help="Run validation in a detached background process")
    val_parser.add_argument("--log-file", type=str, default=None, help="File to write execution logs to")
    val_parser.add_argument("--status-file", type=str, default=None, help="JSON file to write progress status updates to")
    val_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    # 5. Splunk REST API subcommand group
    splunk_parser = subparsers.add_parser(
        "splunk",
        help="Query Splunk Search Head REST API (check, search, indexes, saved-searches, dispatch)",
    )
    splunk_subparsers = splunk_parser.add_subparsers(dest="subcommand", required=True)

    def _add_splunk_conn_args(
        sub: argparse.ArgumentParser,
        *,
        suppress_defaults: bool = False,
    ) -> None:
        opt_default: Any = argparse.SUPPRESS if suppress_defaults else None
        verify_default: Any = argparse.SUPPRESS if suppress_defaults else False
        sub.add_argument("--host", type=str, default=opt_default, help="Splunk Host URL")
        sub.add_argument("--token", type=str, default=opt_default, help="Splunk Bearer Token")
        sub.add_argument(
            "--username", type=str, default=opt_default, help="Splunk Basic Auth Username"
        )
        sub.add_argument(
            "--password", type=str, default=opt_default, help="Splunk Basic Auth Password"
        )
        sub.add_argument(
            "--app",
            type=str,
            default=opt_default,
            help="Splunk app namespace (default: SPLUNK_APP or SplunkEnterpriseSecuritySuite)",
        )
        sub.add_argument(
            "--verify-ssl",
            action="store_true",
            default=verify_default,
            help="Verify SSL certificates (default: False)",
        )
        sub.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    sp_check = splunk_subparsers.add_parser("check", help="Check Splunk REST API connectivity")
    _add_splunk_conn_args(sp_check)

    sp_search = splunk_subparsers.add_parser("search", help="Run an ad-hoc SPL search job")
    sp_search.add_argument("spl", help="SPL search query string")
    sp_search.add_argument(
        "--earliest", type=str, default="-24h", help="Earliest time bound (default: -24h)"
    )
    sp_search.add_argument(
        "--latest", type=str, default="now", help="Latest time bound (default: now)"
    )
    sp_search.add_argument(
        "--count", type=int, default=100, help="Max results to fetch (default: 100)"
    )
    sp_search.add_argument(
        "--offset", type=int, default=0, help="Result pagination offset (default: 0)"
    )
    sp_search.add_argument(
        "--timeout", type=int, default=180, help="Search job timeout in seconds (default: 180)"
    )
    sp_search.add_argument(
        "--format",
        choices=("table", "json", "csv"),
        default="table",
        help="Output format (default: table)",
    )
    sp_search.add_argument(
        "-o", "--output", type=str, default=None, help="Optional export file path (JSON or CSV)"
    )
    _add_splunk_conn_args(sp_search)

    sp_indexes = splunk_subparsers.add_parser("indexes", help="List accessible Splunk indexes")
    _add_splunk_conn_args(sp_indexes)

    sp_saved = splunk_subparsers.add_parser("saved-searches", help="List Splunk saved searches")
    sp_saved.add_argument(
        "--filter",
        type=str,
        default=None,
        help="Case-insensitive filter on saved search name, SPL, or description",
    )
    sp_saved.add_argument(
        "--count", type=int, default=100, help="Max saved searches to list (default: 100)"
    )
    _add_splunk_conn_args(sp_saved)

    sp_dispatch = splunk_subparsers.add_parser(
        "dispatch", help="Dispatch a Splunk saved search by name"
    )
    sp_dispatch.add_argument("name", help="Saved search name")
    sp_dispatch.add_argument(
        "--earliest", type=str, default=None, help="Optional earliest time override"
    )
    sp_dispatch.add_argument(
        "--latest", type=str, default=None, help="Optional latest time override"
    )
    sp_dispatch.add_argument(
        "--count", type=int, default=100, help="Max results to fetch (default: 100)"
    )
    sp_dispatch.add_argument(
        "--timeout", type=int, default=180, help="Search job timeout in seconds (default: 180)"
    )
    sp_dispatch.add_argument(
        "--format",
        choices=("table", "json", "csv"),
        default="table",
        help="Output format (default: table)",
    )
    sp_dispatch.add_argument(
        "-o", "--output", type=str, default=None, help="Optional export file path (JSON or CSV)"
    )
    _add_splunk_conn_args(sp_dispatch)

    # 5b. Splunk Enterprise Security (ES) subgroup
    sp_es = splunk_subparsers.add_parser(
        "es",
        help="Splunk Enterprise Security (ES) operations (notables, correlations, threat-intel, assets, identities, risk)",
    )
    es_subparsers = sp_es.add_subparsers(dest="es_subcommand", required=True)

    es_notables = es_subparsers.add_parser("notables", help="List Splunk ES notable events")
    es_notables.add_argument(
        "--earliest", type=str, default="-24h", help="Earliest time bound (default: -24h)"
    )
    es_notables.add_argument(
        "--latest", type=str, default="now", help="Latest time bound (default: now)"
    )
    es_notables.add_argument(
        "--urgency",
        choices=NOTABLE_URGENCIES,
        default=None,
        help="Filter by notable urgency",
    )
    es_notables.add_argument(
        "--status",
        type=str,
        default=None,
        help=f"Filter by notable status ({', '.join(NOTABLE_STATUS_MAP)} or numeric ID 1-5)",
    )
    es_notables.add_argument("--owner", type=str, default=None, help="Filter by notable owner")
    es_notables.add_argument(
        "--rule-name", type=str, default=None, help="Filter by correlation rule name substring"
    )
    es_notables.add_argument(
        "--search-text", type=str, default=None, help="Free-text filter across notable fields"
    )
    es_notables.add_argument(
        "--tenant", type=str, default=None, help="Filter by resolved tenant ID"
    )
    es_notables.add_argument(
        "--use-v2",
        action="store_true",
        default=False,
        help="Use ES 8.6 Mission Control v2 hybrid backend",
    )
    es_notables.add_argument(
        "--disposition", type=str, default=None, help="Filter by notable/finding disposition"
    )
    es_notables.add_argument(
        "--item-type",
        choices=("all", "findings", "finding_groups", "investigations"),
        default="all",
        help="MC v2 queue item type filter (default: all)",
    )
    es_notables.add_argument(
        "--security-domain", type=str, default=None, help="Filter by security domain"
    )
    es_notables.add_argument("--severity", type=str, default=None, help="Filter by severity")
    es_notables.add_argument("--entity", type=str, default=None, help="Filter by entity/risk_object")
    es_notables.add_argument("--src", type=str, default=None, help="Filter by source IP/host")
    es_notables.add_argument("--dest", type=str, default=None, help="Filter by destination IP/host")
    es_notables.add_argument("--user", type=str, default=None, help="Filter by user")
    es_notables.add_argument("--file-hash", type=str, default=None, help="Filter by file hash")
    es_notables.add_argument(
        "--min-risk-score", type=float, default=None, help="Filter by minimum risk score"
    )
    es_notables.add_argument("--orig-sid", type=str, default=None, help="Filter by orig_sid (SPL)")
    es_notables.add_argument(
        "--raw-query", type=str, default=None, help="Raw text / _raw SPL filter"
    )
    es_notables.add_argument(
        "--include-investigations",
        action="store_true",
        default=False,
        help="Include MC v2 investigations alongside findings",
    )
    es_notables.add_argument(
        "--offset", type=int, default=0, help="Pagination offset (default: 0)"
    )
    es_notables.add_argument("--sort", type=str, default=None, help="Sort specification")
    es_notables.add_argument(
        "--use-spl",
        action="store_true",
        default=False,
        help="Force SPL `notable` fallback backend",
    )
    es_notables.add_argument(
        "--limit", type=int, default=100, help="Max notable events to return (default: 100)"
    )
    es_notables.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table)",
    )
    _add_splunk_conn_args(es_notables)

    es_update = es_subparsers.add_parser(
        "update-notable", help="Update status, urgency, owner, disposition, or comment on a notable"
    )
    es_update.add_argument("event_id", help="Notable event_id (ruleUID)")
    es_update.add_argument(
        "--status",
        type=str,
        default=None,
        help=f"New status ({', '.join(NOTABLE_STATUS_MAP)} or 1-5)",
    )
    es_update.add_argument(
        "--urgency",
        choices=NOTABLE_URGENCIES,
        default=None,
        help="New urgency level",
    )
    es_update.add_argument("--owner", type=str, default=None, help="New notable owner")
    es_update.add_argument("--disposition", type=str, default=None, help="New notable disposition")
    es_update.add_argument("--comment", type=str, default=None, help="Triage audit comment")
    es_update.add_argument(
        "--use-v2",
        action="store_true",
        default=False,
        help="Use MC v2 bulk_update hybrid endpoint (with 404 fallback)",
    )
    es_update.add_argument("--sensitivity", type=str, default=None, help="MC v2 sensitivity level")
    es_update.add_argument("--queue-id", type=str, default=None, help="MC v2 queue ID")
    es_update.add_argument("--earliest", type=str, default=None, help="MC v2 earliest time hint")
    es_update.add_argument("--latest", type=str, default=None, help="MC v2 latest time hint")
    es_update.add_argument(
        "--dry-run",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Preview update without modifying Splunk ES",
    )
    _add_splunk_conn_args(es_update)

    es_corr = es_subparsers.add_parser(
        "correlations", help="List Splunk ES correlation searches"
    )
    es_corr.add_argument(
        "--filter",
        type=str,
        default=None,
        help="Case-insensitive filter across name, label, description, or SPL",
    )
    es_corr.add_argument(
        "--count", type=int, default=200, help="Max saved searches to inspect (default: 200)"
    )
    es_corr.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table)",
    )
    _add_splunk_conn_args(es_corr)

    es_toggle = es_subparsers.add_parser(
        "toggle-correlation", help="Enable or disable a Splunk ES correlation search"
    )
    es_toggle.add_argument("name", help="Exact correlation search name")
    es_toggle_group = es_toggle.add_mutually_exclusive_group(required=True)
    es_toggle_group.add_argument(
        "--enable", action="store_true", default=False, help="Enable the correlation search"
    )
    es_toggle_group.add_argument(
        "--disable", action="store_true", default=False, help="Disable the correlation search"
    )
    es_toggle.add_argument(
        "-y",
        "--yes",
        action="store_true",
        default=False,
        help="Skip interactive confirmation prompt",
    )
    es_toggle.add_argument(
        "--dry-run",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Preview change without modifying Splunk ES",
    )
    _add_splunk_conn_args(es_toggle)

    es_ti = es_subparsers.add_parser(
        "threat-intel", help="Query a Splunk ES Threat Intelligence KV Store collection"
    )
    es_ti.add_argument(
        "collection",
        choices=THREAT_INTEL_COLLECTIONS,
        help="Threat Intelligence KV Store collection name",
    )
    es_ti.add_argument(
        "--limit", type=int, default=100, help="Max entries to return (default: 100)"
    )
    es_ti.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table)",
    )
    _add_splunk_conn_args(es_ti)

    es_assets = es_subparsers.add_parser("assets", help="Lookup Splunk ES assets")
    es_assets.add_argument("--query", type=str, default="", help="Optional asset search query")
    es_assets.add_argument(
        "--limit", type=int, default=50, help="Max assets to return (default: 50)"
    )
    es_assets.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table)",
    )
    _add_splunk_conn_args(es_assets)

    es_identities = es_subparsers.add_parser("identities", help="Lookup Splunk ES identities")
    es_identities.add_argument(
        "--query", type=str, default="", help="Optional identity search query"
    )
    es_identities.add_argument(
        "--limit", type=int, default=50, help="Max identities to return (default: 50)"
    )
    es_identities.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table)",
    )
    _add_splunk_conn_args(es_identities)

    es_risk = es_subparsers.add_parser(
        "risk", help="Query Splunk ES Risk-Based Alerting (RBA) events"
    )
    es_risk.add_argument(
        "--risk-object", type=str, default=None, help="Optional risk_object filter"
    )
    es_risk.add_argument(
        "--earliest", type=str, default="-24h", help="Earliest time bound (default: -24h)"
    )
    es_risk.add_argument(
        "--latest", type=str, default="now", help="Latest time bound (default: now)"
    )
    es_risk.add_argument(
        "--limit", type=int, default=100, help="Max risk events to return (default: 100)"
    )
    es_risk.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table)",
    )
    _add_splunk_conn_args(es_risk)

    es_enrich = es_subparsers.add_parser(
        "enrich",
        help="Enrich Splunk ES notable events or custom SPL results with Recorded Future SOAR v3",
    )
    es_enrich.add_argument(
        "--earliest", type=str, default="-24h", help="Earliest time bound (default: -24h)"
    )
    es_enrich.add_argument(
        "--latest", type=str, default="now", help="Latest time bound (default: now)"
    )
    es_enrich.add_argument(
        "--urgency",
        choices=NOTABLE_URGENCIES,
        default=None,
        help="Filter notables by urgency (ignored when --spl is set)",
    )
    es_enrich.add_argument(
        "--status",
        type=str,
        default=None,
        help=f"Filter notables by status ({', '.join(NOTABLE_STATUS_MAP)} or 1-5; ignored when --spl is set)",
    )
    es_enrich.add_argument(
        "--spl",
        type=str,
        default=None,
        help="Optional custom SPL query to enrich instead of querying `notable`",
    )
    es_enrich.add_argument(
        "--field-map",
        type=str,
        default=None,
        help="Custom Splunk->RF field mapping override (JSON or 'ip=src_ip,dest_ip;domain=dns_query')",
    )
    es_enrich.add_argument(
        "--include-private-ips",
        action="store_true",
        default=False,
        help="Include RFC1918 / non-public IP addresses during IOC extraction",
    )
    es_enrich.add_argument(
        "--write-comments",
        action="store_true",
        default=False,
        help="Post formatted Recorded Future enrichment comments back to Splunk ES notables",
    )
    es_enrich.add_argument(
        "--dry-run",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Preview notable comment write-backs without mutating Splunk ES",
    )
    es_enrich.add_argument(
        "--tenant",
        type=str,
        default=None,
        help="Filter notables by resolved tenant ID before enrichment",
    )
    es_enrich.add_argument(
        "--use-v2",
        action="store_true",
        default=False,
        help="Use ES 8.6 Mission Control v2 hybrid backend when fetching notables",
    )
    es_enrich.add_argument(
        "--limit", type=int, default=100, help="Max events/notables to fetch (default: 100)"
    )
    es_enrich.add_argument(
        "--format",
        choices=("table", "json", "csv"),
        default="table",
        help="Output format (default: table)",
    )
    es_enrich.add_argument(
        "-o",
        "--output",
        type=str,
        default=None,
        help="Optional file path to export enriched results (JSON or CSV)",
    )
    _add_splunk_conn_args(es_enrich)

    # 5c. Splunk ES 8.6 Mission Control v2 & Adaptive Response subcommands
    es_inv = es_subparsers.add_parser(
        "investigations",
        help="List, create, update, or attach findings to Splunk ES Mission Control v2 investigations",
    )
    es_inv.add_argument("--tenant", type=str, default=None, help="Filter investigations by tenant ID")
    es_inv.add_argument("--status", type=str, default=None, help="Filter by status")
    es_inv.add_argument(
        "--urgency", choices=NOTABLE_URGENCIES, default=None, help="Filter by urgency"
    )
    es_inv.add_argument("--owner", type=str, default=None, help="Filter by owner")
    es_inv.add_argument("--disposition", type=str, default=None, help="Filter by disposition")
    es_inv.add_argument("--ids", type=str, default=None, help="Comma-separated investigation IDs")
    es_inv.add_argument("--limit", type=int, default=100, help="Max investigations (default: 100)")
    es_inv.add_argument("--offset", type=int, default=0, help="Pagination offset (default: 0)")
    es_inv.add_argument("--sort", type=str, default=None, help="Sort specification")
    es_inv.add_argument(
        "--format", choices=("table", "json"), default="table", help="Output format (default: table)"
    )
    _add_splunk_conn_args(es_inv)
    es_inv_sub = es_inv.add_subparsers(dest="inv_action")

    es_inv_list = es_inv_sub.add_parser("list", help="List Mission Control v2 investigations")
    es_inv_list.add_argument(
        "--tenant", type=str, default=argparse.SUPPRESS, help="Filter by tenant ID"
    )
    es_inv_list.add_argument(
        "--status", type=str, default=argparse.SUPPRESS, help="Filter by status"
    )
    es_inv_list.add_argument(
        "--urgency",
        choices=NOTABLE_URGENCIES,
        default=argparse.SUPPRESS,
        help="Filter by urgency",
    )
    es_inv_list.add_argument(
        "--owner", type=str, default=argparse.SUPPRESS, help="Filter by owner"
    )
    es_inv_list.add_argument(
        "--disposition", type=str, default=argparse.SUPPRESS, help="Filter by disposition"
    )
    es_inv_list.add_argument(
        "--ids", type=str, default=argparse.SUPPRESS, help="Comma-separated investigation IDs"
    )
    es_inv_list.add_argument(
        "--limit",
        type=int,
        default=argparse.SUPPRESS,
        help="Max investigations (default: 100)",
    )
    es_inv_list.add_argument(
        "--offset",
        type=int,
        default=argparse.SUPPRESS,
        help="Pagination offset (default: 0)",
    )
    es_inv_list.add_argument(
        "--sort", type=str, default=argparse.SUPPRESS, help="Sort specification"
    )
    es_inv_list.add_argument(
        "--format",
        choices=("table", "json"),
        default=argparse.SUPPRESS,
        help="Output format (default: table)",
    )
    _add_splunk_conn_args(es_inv_list, suppress_defaults=True)

    es_inv_create = es_inv_sub.add_parser("create", help="Create a Mission Control v2 investigation")
    es_inv_create.add_argument("--name", required=True, help="Investigation name/title")
    es_inv_create.add_argument("--description", default=None, help="Investigation description")
    es_inv_create.add_argument(
        "--type", dest="investigation_type", default=None, help="Investigation type"
    )
    es_inv_create.add_argument(
        "--status",
        default=argparse.SUPPRESS,
        help=f"Status ({', '.join(MC_FINDING_STATUSES)})",
    )
    es_inv_create.add_argument("--disposition", default=argparse.SUPPRESS, help="Disposition")
    es_inv_create.add_argument("--owner", default=argparse.SUPPRESS, help="Assigned owner")
    es_inv_create.add_argument(
        "--urgency",
        choices=NOTABLE_URGENCIES,
        default=argparse.SUPPRESS,
        help="Urgency level",
    )
    es_inv_create.add_argument("--sensitivity", default=None, help="Sensitivity level")
    es_inv_create.add_argument(
        "--finding-ids", action="append", default=None, help="Finding IDs to attach (comma/repeatable)"
    )
    es_inv_create.add_argument(
        "--finding-times", action="append", default=None, help="Matching finding_times"
    )
    es_inv_create.add_argument("--queue-id", default=None, help="Queue ID")
    es_inv_create.add_argument(
        "--ensure-enriched",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Ensure findings are enriched",
    )
    es_inv_create.add_argument("--yes", action="store_true", default=False, help="Approve creation")
    es_inv_create.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    es_inv_create.add_argument(
        "--format",
        choices=("table", "json"),
        default=argparse.SUPPRESS,
        help="Output format (default: table)",
    )
    _add_splunk_conn_args(es_inv_create, suppress_defaults=True)

    es_inv_update = es_inv_sub.add_parser("update", help="Update a Mission Control v2 investigation")
    es_inv_update.add_argument("investigation_id", help="Investigation GUID/ID")
    es_inv_update.add_argument("--finding-time", default=None, help="Optional finding_time query param")
    es_inv_update.add_argument("--name", default=None, help="Updated name")
    es_inv_update.add_argument("--description", default=None, help="Updated description")
    es_inv_update.add_argument("--status", default=argparse.SUPPRESS, help="Updated status")
    es_inv_update.add_argument("--owner", default=argparse.SUPPRESS, help="Updated owner")
    es_inv_update.add_argument(
        "--urgency",
        choices=NOTABLE_URGENCIES,
        default=argparse.SUPPRESS,
        help="Updated urgency",
    )
    es_inv_update.add_argument("--sensitivity", default=None, help="Updated sensitivity")
    es_inv_update.add_argument(
        "--type", dest="investigation_type", default=None, help="Updated investigation type"
    )
    es_inv_update.add_argument("--queue-id", default=None, help="Updated queue ID")
    es_inv_update.add_argument("--note", default=None, help="Investigation note text")
    es_inv_update.add_argument("--yes", action="store_true", default=False, help="Approve update")
    es_inv_update.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    es_inv_update.add_argument(
        "--format",
        choices=("table", "json"),
        default=argparse.SUPPRESS,
        help="Output format (default: table)",
    )
    _add_splunk_conn_args(es_inv_update, suppress_defaults=True)

    es_inv_attach = es_inv_sub.add_parser(
        "add-findings",
        aliases=["attach"],
        help="Attach findings to an existing investigation",
    )
    es_inv_attach.add_argument("investigation_id", help="Target investigation GUID/ID")
    es_inv_attach.add_argument("finding_ids", nargs="+", help="One or more finding IDs to attach")
    es_inv_attach.add_argument(
        "--finding-times", action="append", default=None, help="Optional matching finding_times"
    )
    es_inv_attach.add_argument(
        "--ensure-enriched",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Ensure findings are enriched",
    )
    es_inv_attach.add_argument("--yes", action="store_true", default=False, help="Approve mutation")
    es_inv_attach.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    es_inv_attach.add_argument(
        "--format",
        choices=("table", "json"),
        default=argparse.SUPPRESS,
        help="Output format (default: table)",
    )
    _add_splunk_conn_args(es_inv_attach, suppress_defaults=True)

    es_notes = es_subparsers.add_parser(
        "notes", help="List, create, update, or delete Mission Control v2 notes"
    )
    es_notes.add_argument("--record-id", default=None, help="Finding or investigation ID")
    es_notes.add_argument("--finding-time", default=None, help="Optional finding_time")
    es_notes.add_argument("--search", default=None, help="Filter notes by search text")
    es_notes.add_argument("--type", dest="note_type", default=None, help="Filter by note type")
    es_notes.add_argument("--limit", type=int, default=50, help="Max notes (default: 50)")
    es_notes.add_argument("--offset", type=int, default=0, help="Pagination offset")
    es_notes.add_argument("--sort", default=None, help="Sort specification")
    es_notes.add_argument(
        "--format", choices=("table", "json"), default="table", help="Output format (default: table)"
    )
    _add_splunk_conn_args(es_notes)
    es_notes_sub = es_notes.add_subparsers(dest="notes_action")

    es_notes_list = es_notes_sub.add_parser("list", help="List notes on a finding or investigation")
    es_notes_list.add_argument("record_id", help="Finding or investigation ID")
    es_notes_list.add_argument(
        "--finding-time", default=argparse.SUPPRESS, help="Optional finding_time"
    )
    es_notes_list.add_argument(
        "--search", default=argparse.SUPPRESS, help="Filter notes by search text"
    )
    es_notes_list.add_argument(
        "--type", dest="note_type", default=argparse.SUPPRESS, help="Filter by note type"
    )
    es_notes_list.add_argument(
        "--limit", type=int, default=argparse.SUPPRESS, help="Max notes (default: 50)"
    )
    es_notes_list.add_argument(
        "--offset", type=int, default=argparse.SUPPRESS, help="Pagination offset"
    )
    es_notes_list.add_argument("--sort", default=argparse.SUPPRESS, help="Sort specification")
    es_notes_list.add_argument(
        "--format",
        choices=("table", "json"),
        default=argparse.SUPPRESS,
        help="Output format (default: table)",
    )
    _add_splunk_conn_args(es_notes_list, suppress_defaults=True)

    es_notes_create = es_notes_sub.add_parser("create", help="Create a Markdown note")
    es_notes_create.add_argument("record_id", help="Finding or investigation ID")
    es_notes_create.add_argument("--content", required=True, help="Markdown note content")
    es_notes_create.add_argument("--title", default=None, help="Optional note title")
    es_notes_create.add_argument(
        "--finding-time", default=argparse.SUPPRESS, help="Optional finding_time"
    )
    es_notes_create.add_argument("--yes", action="store_true", default=False, help="Approve creation")
    es_notes_create.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    es_notes_create.add_argument(
        "--format",
        choices=("table", "json"),
        default=argparse.SUPPRESS,
        help="Output format (default: table)",
    )
    _add_splunk_conn_args(es_notes_create, suppress_defaults=True)

    es_notes_update = es_notes_sub.add_parser("update", help="Update an existing note")
    es_notes_update.add_argument("record_id", help="Finding or investigation ID")
    es_notes_update.add_argument("note_id", help="Note ID")
    es_notes_update.add_argument("--title", default=None, help="Updated note title")
    es_notes_update.add_argument("--content", default=None, help="Updated note content")
    es_notes_update.add_argument(
        "--finding-time", default=argparse.SUPPRESS, help="Optional finding_time"
    )
    es_notes_update.add_argument("--yes", action="store_true", default=False, help="Approve update")
    es_notes_update.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    es_notes_update.add_argument(
        "--format",
        choices=("table", "json"),
        default=argparse.SUPPRESS,
        help="Output format (default: table)",
    )
    _add_splunk_conn_args(es_notes_update, suppress_defaults=True)

    es_notes_del = es_notes_sub.add_parser("delete", help="Delete a note")
    es_notes_del.add_argument("record_id", help="Finding or investigation ID")
    es_notes_del.add_argument("note_id", help="Note ID")
    es_notes_del.add_argument(
        "--finding-time", default=argparse.SUPPRESS, help="Optional finding_time"
    )
    es_notes_del.add_argument("--yes", action="store_true", default=False, help="Approve deletion")
    es_notes_del.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    es_notes_del.add_argument(
        "--format",
        choices=("table", "json"),
        default=argparse.SUPPRESS,
        help="Output format (default: table)",
    )
    _add_splunk_conn_args(es_notes_del, suppress_defaults=True)

    es_history = es_subparsers.add_parser(
        "history", help="Fetch Mission Control v2 audit history for a finding or investigation"
    )
    es_history.add_argument("record_id", help="Finding or investigation ID")
    es_history.add_argument("--finding-time", default=None, help="Optional finding_time")
    es_history.add_argument("--limit", type=int, default=100, help="Max entries (default: 100)")
    es_history.add_argument("--offset", type=int, default=0, help="Pagination offset")
    es_history.add_argument(
        "--exclude-sources", default=None, help="Comma-separated source exclusions"
    )
    es_history.add_argument(
        "--include-findings",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Include linked findings history",
    )
    es_history.add_argument(
        "--format", choices=("table", "json"), default="table", help="Output format (default: table)"
    )
    _add_splunk_conn_args(es_history)

    es_ar_inv = es_subparsers.add_parser(
        "ar-invocations", help="List Adaptive Response modular action invocations"
    )
    es_ar_inv.add_argument("--sid", required=True, help="Originating Splunk search ID (orig_sid)")
    es_ar_inv.add_argument("--rid", required=True, help="Originating result ID (orig_rid)")
    es_ar_inv.add_argument(
        "--format", choices=("table", "json"), default="table", help="Output format (default: table)"
    )
    _add_splunk_conn_args(es_ar_inv)

    es_ar_disp = es_subparsers.add_parser(
        "ar-dispatch", help="List available or dispatch ad-hoc Adaptive Response actions"
    )
    es_ar_disp.add_argument(
        "--list", action="store_true", default=False, help="List available Adaptive Response actions"
    )
    es_ar_disp.add_argument(
        "--all-actions",
        action="store_true",
        default=False,
        help="Include non-adhoc alert actions when using --list",
    )
    es_ar_disp.add_argument("--action", default=None, help="Adaptive Response action name")
    es_ar_disp.add_argument("--sid", default=None, help="Notable orig_sid")
    es_ar_disp.add_argument("--rid", default=None, help="Notable orig_rid")
    es_ar_disp.add_argument(
        "--param",
        action="append",
        default=None,
        help="Action parameter as key=value (repeatable)",
    )
    es_ar_disp.add_argument(
        "--params-json", default=None, help="JSON object of action parameters"
    )
    es_ar_disp.add_argument("--index", default=None, help="Optional target index")
    es_ar_disp.add_argument("--yes", action="store_true", default=False, help="Approve dispatch")
    es_ar_disp.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    es_ar_disp.add_argument(
        "--format", choices=("table", "json"), default="table", help="Output format (default: table)"
    )
    _add_splunk_conn_args(es_ar_disp)

    es_cf = es_subparsers.add_parser(
        "custom-fields",
        help="Inspect tenant settings and auto-discovered Splunk ES custom event_attributes",
    )
    es_cf.add_argument(
        "--refresh", action="store_true", default=False, help="Force refresh from Splunk ES"
    )
    es_cf.add_argument(
        "--offline",
        action="store_true",
        default=False,
        help="Show local tenant/pinned custom field settings without querying Splunk ES",
    )
    es_cf.add_argument(
        "--format", choices=("table", "json"), default="table", help="Output format (default: table)"
    )
    _add_splunk_conn_args(es_cf)

    # 6. Bundle subcommand
