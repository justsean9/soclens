"""Argument parser builder for all SOCLens CLI subcommands."""

from __future__ import annotations

import argparse
import logging
from typing import Any

from soclens import __version__
from soclens.client import (
    LIST_TYPES,
    MALWARE_INTEL_FIELDS,
    PFI_PIPELINES,
    PLAYBOOK_CATEGORY_PATH_MAP,
)
from soclens.llm import SOC_PROMPT_TEMPLATES
from soclens.logos.brand_sync import (
    BRAND_ROW_SORT_FIELDS,
    BRAND_SYNC_ISSUE_CATEGORIES,
    DEFAULT_STATE_FILENAME,
)
from soclens.osint import OSINT_MODULES
from soclens.research import (
    ALL_RESEARCH_MODULES,
)
from soclens.sentinelone import (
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
from soclens.settings import (
    SUPPORTED_ENCRYPTION_MODES,
    SUPPORTED_SECRET_PROVIDERS,
)
from soclens.sigma import (
    SIGMA_OUTPUT_FORMATS,
    SIGMA_PIPELINES,
)
from soclens.splunk_es import (
    MC_FINDING_STATUSES,
    NOTABLE_STATUS_MAP,
    NOTABLE_URGENCIES,
    THREAT_INTEL_COLLECTIONS,
)

logger = logging.getLogger("soclens.cli")

def build_parser() -> argparse.ArgumentParser:
    """Build the unified CLI argument parser for ``soclens``."""
    parser = argparse.ArgumentParser(
        prog="soclens",
        description="SOCLens",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        "-V",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--dry-run",
        "-d",
        action="store_true",
        default=False,
        help="Global dry-run mode (read-only, no API write operations)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit machine-readable JSON output where supported",
    )
    parser.add_argument(
        "--timezone",
        "--tz",
        default=None,
        help="Display timezone for timestamps (e.g. UTC, local, America/New_York, UTC-05:00)",
    )
    parser.add_argument(
        "--admin",
        action="store_true",
        default=False,
        help="Enable Admin mode (e.g. SentinelOne admin actions or Web UI admin view)",
    )
    parser.add_argument(
        "-k",
        "--insecure",
        "--no-verify-ssl",
        dest="insecure",
        action="store_true",
        default=False,
        help="Disable SSL certificate verification for HTTPS requests (for corporate/internal proxy usage)",
    )
    parser.add_argument(
        "--ca-bundle",
        dest="ca_bundle",
        default=None,
        help="Path to custom CA certificate bundle PEM file for HTTPS requests (overrides RF_CA_BUNDLE)",
    )
    parser.add_argument(
        "--no-secret-store",
        dest="no_secret_store",
        action="store_true",
        default=False,
        help="Skip external secret manager / PAM hydration (use env vars or manual settings only)",
    )
    subparsers = parser.add_subparsers(dest="command", required=False, help="Subcommand to execute")

    # 1. Watchlist subcommand
    wl_parser = subparsers.add_parser("watchlist", help="Manage Recorded Future lists & watchlists")
    wl_subparsers = wl_parser.add_subparsers(dest="subcommand")

    wl_list = wl_subparsers.add_parser("list", help="Search and list Recorded Future lists")
    wl_list.add_argument("--type", choices=LIST_TYPES, default=None, help="Filter by RF list type")
    wl_list.add_argument("--name", default=None, help="Filter by list name substring")
    wl_list.add_argument("--limit", type=int, default=100, help="Max items per type query (1-100)")
    wl_list.add_argument(
        "--watch-list-only",
        action="store_true",
        default=False,
        help="Only show lists ending with 'Watch List'",
    )
    wl_list.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    wl_create = wl_subparsers.add_parser("create", help="Create a new Recorded Future list")
    wl_create.add_argument("name", help="Name for the new list")
    wl_create.add_argument(
        "--type",
        choices=LIST_TYPES,
        default="entity",
        help="Recorded Future list type (default: entity)",
    )
    wl_create.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    wl_create.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    wl_info = wl_subparsers.add_parser("info", help="Retrieve metadata for a specific list")
    wl_info.add_argument("list_id", help="The list ID (e.g. report:abc123)")
    wl_info.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    wl_status = wl_subparsers.add_parser("status", help="Retrieve status and size for a specific list")
    wl_status.add_argument("list_id", help="The list ID (e.g. report:abc123)")
    wl_status.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    ent_parser = wl_subparsers.add_parser("entities", help="List entities of a specific watchlist")
    ent_parser.add_argument("list_id", help="The watchlist ID (e.g. report:abc123)")
    ent_parser.add_argument(
        "--sort",
        choices=["none", "name", "id", "type", "status", "annotation"],
        default="none",
        help="Sort entities by column (default: none / API order)",
    )
    ent_parser.add_argument(
        "--desc",
        "--descending",
        dest="descending",
        action="store_true",
        default=False,
        help="Sort in descending order (when --sort is active)",
    )
    ent_parser.add_argument(
        "-f",
        "--filter",
        dest="filter_query",
        default=None,
        help="Case-insensitive substring filter across entity ID, type, status, name, and annotation",
    )
    ent_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    wl_text = wl_subparsers.add_parser("text-entries", help="List text entries of a text-type list")
    wl_text.add_argument("list_id", help="The list ID")
    wl_text.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    wl_tags = wl_subparsers.add_parser("tags", help="List entities with tags on a company list")
    wl_tags.add_argument("list_id", help="The list ID")
    wl_tags.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    wl_rtags = wl_subparsers.add_parser("replace-tags", help="Replace tags on a company list entity")
    wl_rtags.add_argument("list_id", help="The company list ID")
    wl_rtags.add_argument("entity", help="Entity ID or name")
    wl_rtags.add_argument("--tags", required=True, help="Comma-separated list of tags (max 9)")
    wl_rtags.add_argument("--entity-type", default=None, help="Optional entity type")
    wl_rtags.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    wl_rtags.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    add_parser = wl_subparsers.add_parser("add", help="Add a single entity to a watchlist")
    add_parser.add_argument("list_id", help="The watchlist ID")
    add_parser.add_argument("entity_type", help="Recorded Future entity type (e.g. InternetDomainName)")
    add_parser.add_argument("name", help="The entity value/name or RF entity ID")
    add_parser.add_argument("--annotation", default=None, help="Optional context annotation")
    add_parser.add_argument("--resolve", action="store_true", default=False, help="Resolve via entity-match")
    add_parser.add_argument("--is-id", action="store_true", default=False, help="Treat value as raw RF ID")
    add_parser.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    add_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rem_parser = wl_subparsers.add_parser("remove", help="Remove an entity from a watchlist")
    rem_parser.add_argument("list_id", help="The watchlist ID")
    rem_parser.add_argument("entity_id", help="Entity ID or entity type (when 3rd arg provided)")
    rem_parser.add_argument(
        "entity_value",
        nargs="?",
        default=None,
        help="Optional entity value when specifying <entity_type> <entity_value>",
    )
    rem_parser.add_argument(
        "--is-id",
        action="store_true",
        default=False,
        help="Treat entity argument as raw RF entity ID",
    )
    rem_parser.add_argument(
        "--no-resolve",
        action="store_true",
        default=False,
        help="Skip entity ID resolution via watchlist lookup / entity-match",
    )
    rem_parser.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    rem_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    sync_parser = wl_subparsers.add_parser("sync", help="Delta-sync entities from a CSV file to a watchlist")
    sync_parser.add_argument("list_id", help="The watchlist ID")
    sync_parser.add_argument("csv_path", help="Path to the CSV file")
    sync_parser.add_argument(
        "--type",
        default="InternetDomainName",
        help="Recorded Future entity type (default: InternetDomainName)",
    )
    sync_parser.add_argument(
        "--dry-run",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Perform a dry run without API modifications",
    )
    sync_parser.add_argument(
        "--force-remove",
        action="store_true",
        default=False,
        help="Remove all entities not in CSV, even those not added by automated sync",
    )
    sync_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    export_parser = wl_subparsers.add_parser("export", help="Export entities from a watchlist to a file")
    export_parser.add_argument("list_id", help="The watchlist ID")
    export_parser.add_argument("output_path", nargs="?", default=None, help="Output file path")
    export_parser.add_argument("-o", "--output", dest="output_flag", default=None, help="Output file path")
    export_parser.add_argument(
        "--format",
        choices=["csv", "json"],
        default="csv",
        help="Format to save the exported file (default: csv)",
    )
    export_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    liveness_parser = wl_subparsers.add_parser(
        "validate-liveness", help="Validate DNS liveness of all domains in a watchlist"
    )
    liveness_parser.add_argument("list_id", help="The watchlist ID")
    liveness_parser.add_argument(
        "--interactive", action="store_true", help="Prompt to tag offline domains as non-internet"
    )
    liveness_parser.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Dry run")
    liveness_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    sync_logos_parser = wl_subparsers.add_parser(
        "sync-logos", help="Sync brand logo image hashes of domains to a brand image watchlist"
    )
    sync_logos_parser.add_argument("list_id", help="The brand image (hash) watchlist ID")
    sync_logos_parser.add_argument("--domains", help="Comma-separated list of domains to query and sync")
    sync_logos_parser.add_argument("--domains-file", help="File path containing a list of domains")
    sync_logos_parser.add_argument("--source-list-id", help="Source domain watchlist ID to extract domains from")
    sync_logos_parser.add_argument(
        "--dry-run",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Perform a dry run without API modifications",
    )
    sync_logos_parser.add_argument(
        "--output-locations",
        default="discovered_images.json",
        help="Path to save discovered image locations JSON (default: discovered_images.json; empty to skip)",
    )
    sync_logos_parser.add_argument(
        "--ignore-hashes-file",
        help="Path to file containing hashes (MD5, SHA-1, SHA-256) to ignore/tune out",
    )
    sync_logos_parser.add_argument("--ignore-hashes", help="Comma-separated list of hashes to ignore/tune out")
    sync_logos_parser.add_argument(
        "--watch",
        action="store_true",
        default=False,
        help="Run unattended continuous brand logo sync loop",
    )
    sync_logos_parser.add_argument(
        "--interval",
        type=float,
        default=3600.0,
        help="Polling interval in seconds for --watch mode (default: 3600.0)",
    )
    sync_logos_parser.add_argument(
        "--max-runs",
        type=int,
        default=None,
        help="Maximum iterations for --watch mode before exiting",
    )
    sync_logos_parser.add_argument("--state-file", default=None, help="Path to brand_sync_state.json")
    sync_logos_parser.add_argument("--lock-file", default=None, help="Path to lockfile for --watch mode")
    sync_logos_parser.add_argument(
        "--grace-failures",
        type=int,
        default=3,
        help="Consecutive domain failures before pruning hashes (default: 3)",
    )
    sync_logos_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    val_logos_parser = wl_subparsers.add_parser(
        "validate-logos", help="Validate/dry-run sync of brand logo image hashes of domains to a watchlist"
    )
    val_logos_parser.add_argument("list_id", help="The brand image (hash) watchlist ID")
    val_logos_parser.add_argument("--domains", help="Comma-separated list of domains to query")
    val_logos_parser.add_argument("--domains-file", help="File path containing a list of domains")
    val_logos_parser.add_argument("--source-list-id", help="Source domain watchlist ID to extract domains from")
    val_logos_parser.add_argument(
        "--output-locations",
        default="discovered_images.json",
        help="Path to save discovered image locations JSON (default: discovered_images.json; empty to skip)",
    )
    val_logos_parser.add_argument(
        "--ignore-hashes-file",
        help="Path to file containing hashes (MD5, SHA-1, SHA-256) to ignore/tune out",
    )
    val_logos_parser.add_argument("--ignore-hashes", help="Comma-separated list of hashes to ignore/tune out")
    val_logos_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    brand_issues_parser = wl_subparsers.add_parser(
        "brand-issues",
        help="Inspect sorted Brand Sync issues (missing hashes, errors, grace risk, duplicate hashes)",
    )
    brand_issues_parser.add_argument(
        "--list-id",
        default=None,
        help="Optional Brand Hash watchlist ID to cross-reference live entities",
    )
    brand_issues_parser.add_argument(
        "--source-list-id",
        default=None,
        help="Optional Domain watchlist ID to detect never-synced domains",
    )
    brand_issues_parser.add_argument(
        "--state-file",
        default=DEFAULT_STATE_FILENAME,
        help=f"Brand sync state JSON file path (default: {DEFAULT_STATE_FILENAME})",
    )
    brand_issues_parser.add_argument(
        "--category",
        choices=BRAND_SYNC_ISSUE_CATEGORIES,
        default="all",
        help="Issue dashboard category to display (default: all)",
    )
    brand_issues_parser.add_argument(
        "--sort",
        choices=BRAND_ROW_SORT_FIELDS,
        default="severity",
        help="Sort issues by field (default: severity)",
    )
    brand_issues_parser.add_argument(
        "--desc",
        action="store_true",
        default=False,
        help="Sort descending",
    )
    brand_issues_parser.add_argument(
        "--filter",
        "-f",
        dest="filter_query",
        default=None,
        help="Filter issues by domain, status, or reason text",
    )
    brand_issues_parser.add_argument(
        "--grace-failures",
        type=int,
        default=3,
        help="Failure threshold used to flag grace-period risk (default: 3)",
    )
    brand_issues_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    # 2. Recorded Future SOC APIs subcommand
    rf_parser = subparsers.add_parser("rf", help="Query Recorded Future SOC APIs (Entity Match, v2, SOAR, Alerts, Cases, Sandbox)")
    rf_subparsers = rf_parser.add_subparsers(dest="rf_subcommand")

    rf_apis = rf_subparsers.add_parser("apis", help="Show documented Recorded Future API families and CLI mappings")
    rf_apis.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rf_match = rf_subparsers.add_parser(
        "entity-match", aliases=["match"], help="Resolve entity names to Recorded Future entity IDs"
    )
    rf_match.add_argument("name", help="Name or term to match")
    rf_match.add_argument("--types", default=None, help="Comma-separated entity types (e.g. Company,Malware)")
    rf_match.add_argument("--limit", type=int, default=10, help="Max results (default: 10)")
    rf_match.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rf_elookup = rf_subparsers.add_parser("entity-lookup", help="Fetch metadata for an RF entity ID")
    rf_elookup.add_argument("entity_id", help="Recorded Future entity ID")
    rf_elookup.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rf_lookup = rf_subparsers.add_parser("lookup", help="Connect API v2 single-entity lookup")
    rf_lookup.add_argument("entity_type", help="Entity type (ip, domain, hash, url, vulnerability, malware, company)")
    rf_lookup.add_argument("entity_id", help="Entity value or ID")
    rf_lookup.add_argument("--fields", default=None, help="Comma-separated v2 fields")
    rf_lookup.add_argument("--metadata", action="store_true", default=False, help="Include field metadata")
    rf_lookup.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rf_company = rf_subparsers.add_parser("company", help="Connect API v2 company-by-domain lookup")
    rf_company.add_argument("domain", help="Domain name to resolve to owning company")
    rf_company.add_argument("--fields", default=None, help="Comma-separated v2 fields")
    rf_company.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rf_search = rf_subparsers.add_parser("search", help="Connect API v2 entity search")
    rf_search.add_argument("entity_type", help="Entity type (ip, domain, hash, url, vulnerability, company)")
    rf_search.add_argument("--freetext", default=None, help="Free-text search filter")
    rf_search.add_argument("--risk-score", default=None, help="Risk score filter (e.g. '[65,100]')")
    rf_search.add_argument("--limit", type=int, default=20, help="Result limit")
    rf_search.add_argument("--fields", default=None, help="Comma-separated fields")
    rf_search.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rf_risklist = rf_subparsers.add_parser("risklist", help="Fetch or stat a Connect v2 Risk List")
    rf_risklist.add_argument("entity_type", help="Risk list type (ip, domain, hash, url, vulnerability)")
    rf_risklist.add_argument("--format", default="csv/splunk", help="Format (default: csv/splunk)")
    rf_risklist.add_argument("--list-name", default=None, help="Optional risk list name")
    rf_risklist.add_argument("--output", "-o", default=None, help="Optional file path to save risk list")
    rf_risklist.add_argument("--stat", action="store_true", default=False, help="HEAD check ETag/Last-Modified only")
    rf_risklist.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rf_riskrules = rf_subparsers.add_parser("riskrules", help="List Connect v2 risk rules for an entity type")
    rf_riskrules.add_argument("entity_type", help="Entity type (ip, domain, hash, url, vulnerability, company)")
    rf_riskrules.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rf_enrich = rf_subparsers.add_parser("enrich", help="SOAR v3 batch IOC enrichment")
    rf_enrich.add_argument("--ip", action="append", default=None, help="IP address(es)")
    rf_enrich.add_argument("--domain", action="append", default=None, help="Domain(s)")
    rf_enrich.add_argument("--hash", action="append", default=None, help="Hash(es)")
    rf_enrich.add_argument("--url", action="append", default=None, help="URL(s)")
    rf_enrich.add_argument("--vulnerability", action="append", default=None, help="CVE(s)")
    rf_enrich.add_argument("--metadata", action="store_true", default=False, help="Include metadata")
    rf_enrich.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rf_triage = rf_subparsers.add_parser("triage", help="SOAR v3 context triage")
    rf_triage.add_argument("context", help="Triage context name (e.g. phishing, malware, c2)")
    rf_triage.add_argument("--ip", action="append", default=None, help="IP address(es)")
    rf_triage.add_argument("--domain", action="append", default=None, help="Domain(s)")
    rf_triage.add_argument("--hash", action="append", default=None, help="Hash(es)")
    rf_triage.add_argument("--url", action="append", default=None, help="URL(s)")
    rf_triage.add_argument("--vulnerability", action="append", default=None, help="CVE(s)")
    rf_triage.add_argument("--threshold", type=int, default=None, help="Custom risk score threshold")
    rf_triage.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rf_contexts = rf_subparsers.add_parser("contexts", help="List available SOAR v3 triage contexts")
    rf_contexts.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rf_alerts = rf_subparsers.add_parser("alerts", help="Search classic Alerts v3")
    rf_alerts.add_argument("--limit", type=int, default=20, help="Max alerts (1-1000)")
    rf_alerts.add_argument("--offset", type=int, default=0, help="Starting offset")
    rf_alerts.add_argument("--status", default=None, help="Status filter (statusInPortal)")
    rf_alerts.add_argument("--triggered", default=None, help="Triggered range filter")
    rf_alerts.add_argument("--rule", default=None, help="Alert rule ID filter")
    rf_alerts.add_argument("--freetext", default=None, help="Free-text filter")
    rf_alerts.add_argument("--alert-id", default=None, help="Fetch single Alert v3 detail by ID")
    rf_alerts.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rf_pb = rf_subparsers.add_parser("playbook-alerts", help="Search or inspect Playbook Alerts")
    rf_pb.add_argument(
        "--categories",
        default="domain_abuse,malicious_sites",
        help=f"Comma-separated categories (known: {', '.join(sorted(PLAYBOOK_CATEGORY_PATH_MAP))})",
    )
    rf_pb.add_argument("--statuses", default=None, help="Comma-separated status filters")
    rf_pb.add_argument("--limit", type=int, default=20, help="Max results")
    rf_pb.add_argument("--alert-id", default=None, help="Inspect specific Playbook Alert ID")
    rf_pb.add_argument("--category", default="domain_abuse", help="Category for --alert-id lookup")
    rf_pb.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rf_cases = rf_subparsers.add_parser("cases", help="Search or inspect Recorded Future Cases")
    rf_cases.add_argument("--statuses", default=None, help="Comma-separated status filters")
    rf_cases.add_argument("--priorities", default=None, help="Comma-separated priority filters")
    rf_cases.add_argument("--limit", type=int, default=20, help="Max results")
    rf_cases.add_argument("--case-id", default=None, help="Lookup specific case ID")
    rf_cases.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rf_sb = rf_subparsers.add_parser("sandbox", help="Search or inspect Recorded Future Sandbox samples")
    rf_sb.add_argument("--query", default=None, help="Sandbox search query")
    rf_sb.add_argument("--sample-id", default=None, help="Fetch sample status/overview")
    rf_sb.add_argument("--overview", action="store_true", default=False, help="Fetch full overview.json for --sample-id")
    rf_sb.add_argument("--limit", type=int, default=20, help="Max search results")
    rf_sb.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rf_fields = rf_subparsers.add_parser("fields", help="List available Connect v2 fields for an entity type")
    rf_fields.add_argument("entity_type", help="Entity type (ip, domain, hash, url, vulnerability, company, malware)")
    rf_fields.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    rf_ext = rf_subparsers.add_parser("extension", help="Query Connect v2 third-party Intelligence Card extensions")
    rf_ext.add_argument("entity_type", nargs="?", default=None, help="Entity type (ip, domain, hash, url, vulnerability, malware)")
    rf_ext.add_argument("entity_id", nargs="?", default=None, help="Entity value or RF ID")
    rf_ext.add_argument("extension", nargs="?", default=None, help="Extension name")
    rf_ext.add_argument("--list", action="store_true", default=False, help="List documented extensions per entity type")
    rf_ext.add_argument("--metadata", action="store_true", default=False, help="Include extension metadata")
    rf_ext.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    # 3. Threat Research subcommand (all Recorded Future APIs)
    res_parser = subparsers.add_parser(
        "research",
        help="Run comprehensive multi-API Recorded Future threat research & surface queries",
    )
    res_subparsers = res_parser.add_subparsers(dest="research_subcommand")

    res_inv = res_subparsers.add_parser(
        "investigate",
        aliases=["dossier"],
        help="Run a full cross-API threat research dossier on any indicator, CVE, malware, actor, or text",
    )
    res_inv.add_argument("target", help="IP, domain, hash, URL, CVE, malware, threat actor, MITRE ID, or text")
    res_inv.add_argument(
        "--type",
        choices=[
            "auto",
            "ip",
            "domain",
            "hash",
            "url",
            "vulnerability",
            "malware",
            "actor",
            "company",
            "email",
            "mitre",
            "asn",
            "entity_id",
            "text",
        ],
        default="auto",
        help="Explicit target type override (default: auto-detect)",
    )
    res_inv.add_argument(
        "--modules",
        action="append",
        default=None,
        help=f"Comma-separated RF or OSINT modules (available: {', '.join(ALL_RESEARCH_MODULES)})",
    )
    res_inv.add_argument("--no-osint", action="store_true", default=False, help="Disable passive free OSINT enrichment (RF only)")
    res_inv.add_argument("--osint-only", action="store_true", default=False, help="Run passive free OSINT only (no RF API token required)")
    res_inv.add_argument(
        "--osint-sources",
        action="append",
        default=None,
        help=f"Comma-separated OSINT sources or aliases (e.g. whois,dns,shodan,vt,otx; available: {', '.join(OSINT_MODULES)})",
    )
    res_inv.add_argument("--deep", action="store_true", default=False, help="Include Connect v2 extensions")
    res_inv.add_argument("--extensions", action="append", default=None, help="Specific v2 extensions to query")
    res_inv.add_argument(
        "--links-scope",
        choices=["small", "medium", "large"],
        default="medium",
        help="Links Graph search depth (default: medium)",
    )
    res_inv.add_argument("--links-timeframe", default="-30d", help="Links Graph technical timeframe (default: -30d)")
    res_inv.add_argument("--limit", type=int, default=20, help="Result limit per API surface (default: 20)")
    res_inv.add_argument("-o", "--output", default=None, help="Optional output file path (.md or .json)")
    res_inv.add_argument(
        "--format",
        choices=["markdown", "json"],
        default=None,
        help="Output file format when --output is set (default: infer from suffix or markdown)",
    )
    res_inv.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_caps = res_subparsers.add_parser("capabilities", help="Probe token entitlements across all Recorded Future APIs")
    res_caps.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_osint = res_subparsers.add_parser(
        "osint",
        help="Run passive free OSINT enrichment (WHOIS/RDAP, DNS/DoH, GeoIP, BGP, Shodan, crt.sh, VT, OTX, etc.) without needing an RF token",
    )
    res_osint.add_argument("target", nargs="?", default=None, help="Domain, IP, URL, hash, CVE, ASN, or email to enrich")
    res_osint.add_argument(
        "--type",
        choices=["auto", "ip", "domain", "hash", "url", "vulnerability", "asn", "email"],
        default="auto",
        help="Explicit target type override (default: auto-detect)",
    )
    res_osint.add_argument(
        "--sources",
        action="append",
        default=None,
        help="Comma-separated OSINT sources or aliases (e.g. whois,dns,shodan,vt,otx,abuseipdb,abusech)",
    )
    res_osint.add_argument(
        "--list-sources",
        action="store_true",
        default=False,
        help="List all built-in free passive OSINT sources, tiers, and key configuration status",
    )
    res_osint.add_argument("-o", "--output", default=None, help="Optional output file path (.md or .json)")
    res_osint.add_argument(
        "--format",
        choices=["markdown", "json"],
        default=None,
        help="Output file format when --output is set (default: infer from suffix or markdown)",
    )
    res_osint.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_links = res_subparsers.add_parser("links", help="Query the Recorded Future Links relationship graph")
    res_links.add_argument("entities", nargs="*", help="Entity ID(s) or IOCs to query")
    res_links.add_argument("--types", action="append", default=None, help="Filter linked entity types (e.g. type:IpAddress)")
    res_links.add_argument("--sections", action="append", default=None, help="Filter link section IDs")
    res_links.add_argument("--sources", action="append", default=None, help="Filter sources: technical, insikt")
    res_links.add_argument("--timeframe", default="-30d", help="Technical timeframe (default: -30d)")
    res_links.add_argument("--scope", choices=["small", "medium", "large"], default="medium", help="Search scope")
    res_links.add_argument("--connected", action="append", default=None, help="Filter by connected entities")
    res_links.add_argument("--per-type", type=int, default=25, help="Max results per entity type (default: 25)")
    res_links.add_argument(
        "--metadata",
        choices=["entities", "events", "sections"],
        default=None,
        help="Retrieve Links metadata instead of searching",
    )
    res_links.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_notes = res_subparsers.add_parser("notes", help="Search, inspect, or export Insikt & Enterprise Analyst Notes")
    res_notes.add_argument("--entity", default=None, help="Filter by entity ID")
    res_notes.add_argument("--topic", default=None, help="Topic name or RF topic ID")
    res_notes.add_argument("--title", default=None, help="Filter by title substring")
    res_notes.add_argument("--label", default=None, help="Filter by label")
    res_notes.add_argument("--source", default=None, help="Filter by source ID")
    res_notes.add_argument("--published", default=None, help="Published after date (e.g. -30d or 2026-01-01)")
    res_notes.add_argument("--enterprise-only", action="store_true", default=False, help="Enterprise-authored notes only")
    res_notes.add_argument("--note-id", default=None, help="Lookup specific Analyst Note ID")
    res_notes.add_argument("--serialization", choices=["id", "min", "full"], default="full", help="Serialization depth")
    res_notes.add_argument("--export", choices=["html", "pdf"], default=None, help="Export --note-id as html or pdf")
    res_notes.add_argument("--attachment", action="store_true", default=False, help="Download attachment for --note-id")
    res_notes.add_argument("-o", "--output", default=None, help="Output file path for --export or --attachment")
    res_notes.add_argument("--topics", action="store_true", default=False, help="List all 37 Analyst Note topics and IDs")
    res_notes.add_argument("--limit", type=int, default=20, help="Max results (default: 20)")
    res_notes.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_actors = res_subparsers.add_parser("actors", help="Search Threat Actors and query Threat Actor Threat Maps")
    res_actors.add_argument("--query", default=None, help="Actor name/prefix search (supports exact:, prefix:, infix:)")
    res_actors.add_argument("--map", action="store_true", default=False, help="Fetch organizational Threat Actor Threat Map")
    res_actors.add_argument("--org-id", default=None, help="Optional multi-org Threat Map orgId")
    res_actors.add_argument("--categories", action="store_true", default=False, help="List Threat Actor categories")
    res_actors.add_argument("--threat-maps", action="store_true", default=False, help="List available Threat Maps")
    res_actors.add_argument("--limit", type=int, default=25, help="Max results (default: 25)")
    res_actors.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_mal = res_subparsers.add_parser("malware", help="Research malware via Malware Intelligence, Threat Maps & Connect v2")
    res_mal.add_argument("--query", default=None, help="Malware Intelligence query string")
    res_mal.add_argument("--nl", action="store_true", default=False, help="Use natural-language Malware Intel query")
    res_mal.add_argument("--iocs", action="store_true", default=False, help="Query Malware Intel by IOC lists")
    res_mal.add_argument("--ip", action="append", default=None, help="IP IOC(s) for --iocs")
    res_mal.add_argument("--domain", action="append", default=None, help="Domain IOC(s) for --iocs")
    res_mal.add_argument("--hash", action="append", default=None, help="SHA-256 hash(es) for --iocs")
    res_mal.add_argument("--url", action="append", default=None, help="URL IOC(s) for --iocs")
    res_mal.add_argument("--operator", choices=["or", "and"], default="or", help="IOC boolean operator (default: or)")
    res_mal.add_argument(
        "--field",
        choices=list(MALWARE_INTEL_FIELDS),
        default="sha256",
        help="Malware Intel aggregation field (default: sha256)",
    )
    res_mal.add_argument("--start-date", default=None, help="Start date YYYY-MM-DD (default: 90d ago, min 2023-11-01)")
    res_mal.add_argument("--end-date", default=None, help="Optional end date YYYY-MM-DD")
    res_mal.add_argument("--reports-sha256", default=None, help="Fetch sandbox reports for SHA-256")
    res_mal.add_argument("--map", action="store_true", default=False, help="Fetch organizational Malware Threat Map")
    res_mal.add_argument("--org-id", default=None, help="Optional multi-org Threat Map orgId")
    res_mal.add_argument("--categories", action="store_true", default=False, help="List Malware categories")
    res_mal.add_argument("--v2-search", default=None, help="Search Malware entities via Connect v2")
    res_mal.add_argument("--v2-lookup", default=None, help="Lookup Malware entity ID via Connect v2")
    res_mal.add_argument("--limit", type=int, default=25, help="Max results (default: 25)")
    res_mal.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_risk = res_subparsers.add_parser("risk", help="Query Risk History timelines and active company risk rule evidence")
    res_risk.add_argument("--history", nargs="+", default=None, help="Entity ID(s) for Risk History timeline")
    res_risk.add_argument("--from", dest="from_date", default=None, help="Start date/time for Risk History")
    res_risk.add_argument("--to", dest="to_date", default=None, help="End date/time for Risk History")
    res_risk.add_argument("--company", default=None, help="Company entity ID for active risk rule evidence")
    res_risk.add_argument("--rule", default=None, help="Risk rule alias (e.g. openPort)")
    res_risk.add_argument("--limit", type=int, default=50, help="Max evidence records (default: 50)")
    res_risk.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_ident = res_subparsers.add_parser("identity", help="Query Identity & Credential Intelligence")
    res_ident.add_argument("--domains", action="append", default=None, help="Domain(s) for credential search")
    res_ident.add_argument("--subjects", action="append", default=None, help="Email/username subjects for lookup")
    res_ident.add_argument("--hostname", default=None, help="Hostname lookup")
    res_ident.add_argument("--ip", default=None, help="IP address lookup")
    res_ident.add_argument("--password-hash", default=None, help="Password hash or 5-char prefix lookup")
    res_ident.add_argument("--algorithm", default="SHA1", help="Hash algorithm for --password-hash (default: SHA1)")
    res_ident.add_argument("--dump", action="append", default=None, help="Search breach dump metadata by name")
    res_ident.add_argument("--incident-source", default=None, help="Incident report for malware log source")
    res_ident.add_argument("--detections", action="store_true", default=False, help="Fetch identity detections")
    res_ident.add_argument("--novel-only", action="store_true", default=False, help="Filter detections to novel exposures")
    res_ident.add_argument("--malware-only", action="store_true", default=False, help="Filter detections to stealer malware")
    res_ident.add_argument("--limit", type=int, default=25, help="Max results (default: 25)")
    res_ident.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_ext = res_subparsers.add_parser("extension", help="Query Connect v2 third-party extensions")
    res_ext.add_argument("entity_type", nargs="?", default=None, help="Entity type (ip, domain, hash, url, vulnerability, malware)")
    res_ext.add_argument("entity_id", nargs="?", default=None, help="Entity value or RF ID")
    res_ext.add_argument("extension", nargs="?", default=None, help="Extension name")
    res_ext.add_argument("--list", action="store_true", default=False, help="List supported extensions")
    res_ext.add_argument("--metadata", action="store_true", default=False, help="Include extension metadata")
    res_ext.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_rules = res_subparsers.add_parser("rules", help="Search Insikt Detection Rules (Sigma/YARA/Snort) & Alert Rules")
    res_rules.add_argument("--entity", action="append", default=None, help="Filter by RF entity ID(s)")
    res_rules.add_argument("--title", default=None, help="Filter by rule title substring")
    res_rules.add_argument("--types", default="sigma,yara,snort", help="Comma-separated rule types (default: sigma,yara,snort)")
    res_rules.add_argument("--days", type=int, default=None, help="Rules updated in last N days")
    res_rules.add_argument("--entities-list", action="store_true", default=False, help="List entities linked to detection rules")
    res_rules.add_argument("--entity-types", action="store_true", default=False, help="List entity types in detection rules")
    res_rules.add_argument("--alert-rules", default=None, nargs="?", const="", help="Search classic Alert Rules (optional freetext)")
    res_rules.add_argument("--limit", type=int, default=50, help="Max results (default: 50)")
    res_rules.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_ci = res_subparsers.add_parser("collective-insights", help="Search Collective Insights enriched detections & exclusions")
    res_ci.add_argument("--malware", default=None, help="Filter by malware name")
    res_ci.add_argument("--actor", default=None, help="Filter by threat actor name")
    res_ci.add_argument("--mitre", default=None, help="Filter by MITRE ATT&CK code")
    res_ci.add_argument("--indicator-type", default=None, help="Filter by indicator type")
    res_ci.add_argument("--from", dest="from_date", default=None, help="Start detection time")
    res_ci.add_argument("--to", dest="to_date", default=None, help="End detection time")
    res_ci.add_argument("--exclusions-org", default=None, help="List exclusion items for organization ID")
    res_ci.add_argument("--limit", type=int, default=25, help="Max results (default: 25)")
    res_ci.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_fusion = res_subparsers.add_parser("fusion", help="Browse, stat, and download Fusion v3 datasets")
    res_fusion.add_argument("--ls", default=None, nargs="?", const="/public", help="List Fusion directory (default: /public)")
    res_fusion.add_argument("--stat", default=None, help="HEAD check Fusion file metadata")
    res_fusion.add_argument("--get", default=None, help="Download Fusion file path")
    res_fusion.add_argument("-o", "--output", default=None, help="Output file path for --get")
    res_fusion.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_taxii = res_subparsers.add_parser("taxii2", help="Explore STIX / TAXII 2.1 feeds")
    res_taxii.add_argument("--discover", action="store_true", default=False, help="Discover TAXII 2.1 server & roots")
    res_taxii.add_argument("--collections", action="store_true", default=False, help="List collections under --root")
    res_taxii.add_argument("--objects", default=None, help="Fetch STIX 2.1 objects from collection ID")
    res_taxii.add_argument("--root", default="default", choices=["default", "large", "opencti", "test"], help="TAXII API root")
    res_taxii.add_argument("--added-after", default=None, help="ISO timestamp filter")
    res_taxii.add_argument("--limit", type=int, default=50, help="Max objects (1-1000, default: 50)")
    res_taxii.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_ato = res_subparsers.add_parser("ato", help="Query Autonomous Threat Operations sources, profiles, indicators & rules")
    res_ato.add_argument("--sources", action="store_true", default=False, help="List custom ATO intelligence sources")
    res_ato.add_argument("--profiles", choices=["hunting", "detection", "prevention"], default=None, help="Query ATO profiles by kind")
    res_ato.add_argument("--indicators", default=None, help="Fetch indicators for ATO profile ID")
    res_ato.add_argument("--rules", default=None, help="Fetch detection rules for ATO profile ID")
    res_ato.add_argument("--kind", choices=["detection", "prevention"], default="detection", help="Profile kind for --indicators/--rules")
    res_ato.add_argument("--limit", type=int, default=50, help="Max indicators (default: 50)")
    res_ato.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_sb = res_subparsers.add_parser("sandbox", help="Deep research on Recorded Future Sandbox v0 reports & YARA rules")
    res_sb.add_argument("--query", default=None, help="Search sandbox samples")
    res_sb.add_argument("--list", choices=["owned", "org", "public"], default=None, help="List sandbox submissions by scope")
    res_sb.add_argument("--sample-id", default=None, help="Sample ID to inspect")
    res_sb.add_argument(
        "--report",
        choices=["overview", "summary", "static", "dynamic", "urlscan"],
        default="overview",
        help="Report type for --sample-id (default: overview)",
    )
    res_sb.add_argument("--task-id", default="behavioral1", help="Task ID for --report dynamic (default: behavioral1)")
    res_sb.add_argument("--screenshot", action="store_true", default=False, help="Download URL scan screenshot PNG")
    res_sb.add_argument("-o", "--output", default=None, help="Output file path for --screenshot")
    res_sb.add_argument("--yara", action="store_true", default=False, help="List custom Sandbox YARA rules")
    res_sb.add_argument("--yara-rule", default=None, help="Fetch source for named Sandbox YARA rule")
    res_sb.add_argument("--limit", type=int, default=20, help="Max results (default: 20)")
    res_sb.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_asi = res_subparsers.add_parser("asi", help="Query Attack Surface Intelligence (ASI) projects, assets & exposures")
    res_asi.add_argument("--projects", action="store_true", default=False, help="List ASI projects")
    res_asi.add_argument("--assets", default=None, help="Find assets in ASI project ID")
    res_asi.add_argument("--asset", nargs=2, metavar=("PROJECT_ID", "ASSET_ID"), default=None, help="Read single ASI asset")
    res_asi.add_argument("--asset-exposures", nargs=2, metavar=("PROJECT_ID", "ASSET_ID"), default=None, help="List exposures for asset")
    res_asi.add_argument("--exposures", default=None, help="List exposure signatures in project ID")
    res_asi.add_argument("--signatures", default=None, help="List catalog signatures in project ID")
    res_asi.add_argument("--asset-type", default=None, help="Filter assets by type")
    res_asi.add_argument("--apex", default=None, help="Filter assets by apex domain")
    res_asi.add_argument("--severity", default=None, help="Filter by severity (informational, moderate, critical)")
    res_asi.add_argument("--cve", default=None, help="Filter exposures/signatures by CVE ID")
    res_asi.add_argument("--limit", type=int, default=50, help="Max results (default: 50)")
    res_asi.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_pfi = res_subparsers.add_parser("pfi", help="Query Payment Fraud Intelligence (PFI) tasks and pipelines")
    res_pfi.add_argument("--tasks", action="store_true", default=False, help="List queued PFI tasks")
    res_pfi.add_argument("--status", default=None, help="Check PFI task status by ID")
    res_pfi.add_argument(
        "--preview",
        default=None,
        help=f"Dry-run record count for pipeline ({', '.join(PFI_PIPELINES)})",
    )
    res_pfi.add_argument("--query", default=None, help="Optional PFI pipeline query string")
    res_pfi.add_argument("--from", dest="from_date", default="now-7d/d", help="Elasticsearch range start (default: now-7d/d)")
    res_pfi.add_argument("--to", dest="to_date", default="now/d", help="Elasticsearch range end (default: now/d)")
    res_pfi.add_argument("--pickup", default=None, help="Download completed PFI task output by ID")
    res_pfi.add_argument("--format", choices=["json", "csv"], default="json", help="Format for --pickup (default: json)")
    res_pfi.add_argument("--columns", default=None, help="Comma-separated columns for --pickup")
    res_pfi.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    res_rr = res_subparsers.add_parser("riskrecon", help="Query RiskRecon third-party posture, ratings & findings")
    res_rr.add_argument("--toes", action="store_true", default=False, help="List RiskRecon TOEs")
    res_rr.add_argument("--domain", default=None, help="Lookup RiskRecon TOE by domain")
    res_rr.add_argument("--cve", default=None, help="Lookup RiskRecon TOEs affected by CVE")
    res_rr.add_argument("--ratings", default=None, help="Get ratings for TOE ID")
    res_rr.add_argument("--findings", default=None, help="Get paginated findings for TOE ID")
    res_rr.add_argument("--severity", default=None, help="Severity filter for --findings")
    res_rr.add_argument("--hosts", default=None, help="Get discovered hosts for TOE ID")
    res_rr.add_argument("--breaches", action="store_true", default=False, help="List portfolio breach events")
    res_rr.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    # 3. Sigma rules subcommand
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
    bundle_parser = subparsers.add_parser("bundle", help="Build an air-gapped deployment ZIP bundle")
    bundle_parser.add_argument("--workspace", default=None, help="Workspace directory (default: SOCLENS_HOME or CWD)")
    bundle_parser.add_argument("-o", "--output", default=None, help="Output ZIP file path or directory")
    bundle_parser.add_argument(
        "--wheelhouse",
        action="store_true",
        default=False,
        help=(
            "Include an offline wheelhouse inside the ZIP (reuses local wheelhouse/ offline "
            "when present, or downloads/stages dependencies)"
        ),
    )
    bundle_parser.add_argument(
        "--target-platform",
        default=None,
        help="Target platform tag (e.g. 'all', 'pure', 'win_amd64', 'manylinux2014_x86_64')",
    )
    bundle_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    # 6. Standalone Zero-EXE Web UI subcommand
    web_parser = subparsers.add_parser(
        "web",
        help="Launch the zero-EXE standalone tiling Web UI (Edge --app / localhost)",
    )
    web_parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Localhost TCP port to bind (default: 0 for ephemeral port)",
    )
    web_parser.add_argument(
        "--no-browser",
        action="store_true",
        default=False,
        help="Start the localhost web server without auto-opening a browser window",
    )
    web_parser.add_argument(
        "--admin",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Enable Admin views and endpoints in the Web UI",
    )
    web_parser.add_argument(
        "--workspace",
        default=None,
        help="Workspace directory override",
    )
    web_parser.add_argument(
        "--dry-run",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Read-only dry-run mode",
    )
    web_parser.add_argument(
        "--headless",
        "--headless-backend",
        dest="headless_backend",
        action="store_true",
        default=False,
        help="Run as a headless automated backend (allows global/admin tokens; never for interactive user space)",
    )

    # 7. SentinelOne Management API v2.1 subcommands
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
    llm_parser = subparsers.add_parser(
        "llm",
        help="Interact with Local LLMs (Ollama/OpenAI), Google Gemini API, or Microsoft Copilot agents",
    )
    llm_subparsers = llm_parser.add_subparsers(dest="llm_subcommand", metavar="SUBCOMMAND")

    def _add_llm_conn_args(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--provider",
            choices=[
                "ollama",
                "openai",
                "gemini",
                "m365_copilot",
                "copilot_studio",
                "copilot_directline",
                "security_copilot",
            ],
            default=None,
            help="AI provider (default: RF_LLM_PROVIDER or ollama)",
        )
        p.add_argument(
            "--base-url",
            default=None,
            help="Provider base URL or Copilot Studio Token Endpoint",
        )
        p.add_argument(
            "--api-key",
            default=None,
            help="Optional API key (OpenAI/Gemini), MS Graph Bearer token, or Direct Line secret",
        )
        p.add_argument(
            "--agent",
            default=None,
            help="Named Copilot/LLM agent preset from ms_copilot_agents_json",
        )
        p.add_argument(
            "--auth-mode",
            default=None,
            choices=[
                "token",
                "az_cli",
                "pac_cli",
                "entra_interactive",
                "entra_device_code",
                "entra_client_credentials",
            ],
            help="Microsoft Copilot auth mode override",
        )
        p.add_argument("--tenant-id", default=None, help="Microsoft Entra ID tenant ID or domain")
        p.add_argument("--client-id", default=None, help="Microsoft Entra ID application (client) ID")
        p.add_argument("--d2e-url", default=None, help="Copilot Studio Direct-to-Engine URL")
        p.add_argument("--env-id", default=None, help="Power Platform Environment ID for Copilot Studio D2E")
        p.add_argument("--schema", default=None, help="Copilot Studio Agent schema name for D2E")
        p.add_argument("--timeout", type=float, default=None, help="HTTP timeout in seconds")
        p.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    llm_status = llm_subparsers.add_parser("status", help="Check LLM or Microsoft Copilot connectivity")
    _add_llm_conn_args(llm_status)

    llm_models = llm_subparsers.add_parser("models", help="List available models or Copilot agents")
    _add_llm_conn_args(llm_models)

    llm_agents = llm_subparsers.add_parser(
        "agents", help="List configured named Microsoft Copilot / LLM agent presets"
    )
    llm_agents.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    llm_chat = llm_subparsers.add_parser("chat", help="Send a prompt or file to the LLM or Copilot agent")
    _add_llm_conn_args(llm_chat)
    llm_chat.add_argument("--prompt", default=None, help="User prompt text")
    llm_chat.add_argument("--system", default=None, help="Optional system prompt override")
    llm_chat.add_argument("--model", default=None, help="Model or agent name (default: RF_LLM_MODEL)")
    llm_chat.add_argument(
        "--conversation-id",
        default=None,
        help="Optional existing Copilot / Security Copilot conversation or session ID to continue",
    )
    llm_chat.add_argument(
        "--template",
        choices=list(SOC_PROMPT_TEMPLATES.keys()),
        default="freeform",
        help="SOC prompt template (default: freeform)",
    )
    llm_chat.add_argument("--file", default=None, help="Optional file path to include as analysis content")
    llm_chat.add_argument("--temperature", type=float, default=None, help="Sampling temperature (0.0-2.0)")
    llm_chat.add_argument("--max-tokens", type=int, default=None, help="Optional max output tokens")
    llm_chat.add_argument(
        "--tools",
        action="store_true",
        default=False,
        help="Enable read-only SOC tools (Splunk, Splunk ES, SentinelOne, Recorded Future, OSINT) governed by AI Control Panel policy and audit log",
    )
    llm_chat.add_argument(
        "--max-tool-steps",
        type=int,
        default=None,
        help="Override maximum read-only tool steps for this chat run (1-500)",
    )
    llm_chat.add_argument(
        "--workspace",
        default=None,
        help="Workspace directory for AI policy and audit log storage",
    )

    llm_sigma = llm_subparsers.add_parser(
        "explain-sigma",
        help="Explain a Sigma rule from a YAML file or cached RF rule ID using the local LLM",
    )
    _add_llm_conn_args(llm_sigma)
    llm_sigma.add_argument("--file", default=None, help="Path to a Sigma YAML or SPL rule file")
    llm_sigma.add_argument("--rule-id", default=None, help="Cached Sigma rule ID to look up and explain")
    llm_sigma.add_argument("--model", default=None, help="Model name (default: RF_LLM_MODEL)")
    llm_sigma.add_argument("--workspace", default=None, help="Workspace directory for cached Sigma rules")

    llm_kill = llm_subparsers.add_parser(
        "kill",
        help="Engage, resume, or inspect the global AI Kill Switch",
    )
    kill_grp = llm_kill.add_mutually_exclusive_group()
    kill_grp.add_argument(
        "--on",
        action="store_true",
        help="Engage AI Kill Switch (halt all AI actions)",
    )
    kill_grp.add_argument(
        "--off",
        "--resume",
        dest="off",
        action="store_true",
        help="Disengage AI Kill Switch (resume AI actions)",
    )
    kill_grp.add_argument(
        "--status",
        action="store_true",
        help="Show current AI Kill Switch status",
    )
    llm_kill.add_argument(
        "--workspace",
        default=None,
        help="Workspace directory for AI policy and audit log storage",
    )
    llm_kill.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="JSON output",
    )

    llm_policy = llm_subparsers.add_parser(
        "policy",
        help="View or configure AI tool limits and global kill button settings",
    )
    llm_policy.add_argument(
        "--max-tool-steps",
        type=int,
        default=None,
        help="Max read-only tool steps per run (1-500)",
    )
    llm_policy.add_argument(
        "--max-identical-calls",
        type=int,
        default=None,
        help="Max identical tool call retries (1-50)",
    )
    llm_policy.add_argument(
        "--max-tool-failures",
        type=int,
        default=None,
        help="Max failures per tool before halting (1-100)",
    )
    llm_policy.add_argument(
        "--kill-visible",
        choices=("true", "false"),
        default=None,
        help="Show global kill button in every dashboard",
    )
    llm_policy.add_argument(
        "--kill-hotkey",
        choices=("f12", "f11", "ctrl+backslash", "none"),
        default=None,
        help="Global kill switch hotkey",
    )
    llm_policy.add_argument(
        "--kill-label",
        default=None,
        help="Global kill switch button label (max 20 chars)",
    )
    llm_policy.add_argument(
        "--kill-confirm-engage",
        choices=("true", "false"),
        default=None,
        help="Require confirmation before halting AI",
    )
    llm_policy.add_argument(
        "--kill-confirm-resume",
        choices=("true", "false"),
        default=None,
        help="Require confirmation before resuming AI",
    )
    llm_policy.add_argument(
        "--kill-persist",
        choices=("true", "false"),
        default=None,
        help="Keep AI halted across app restarts",
    )
    llm_policy.add_argument(
        "--workspace",
        default=None,
        help="Workspace directory for AI policy and audit log storage",
    )
    llm_policy.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="JSON output",
    )

    llm_auth = llm_subparsers.add_parser(
        "auth",
        help="Sign in or inspect Microsoft Entra ID auth for Copilot Studio / M365 / Security Copilot",
    )
    llm_auth_sub = llm_auth.add_subparsers(dest="llm_auth_action", metavar="ACTION")

    def _add_ms_auth_args(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--provider",
            choices=["copilot_studio", "copilot_directline", "m365_copilot", "security_copilot"],
            default="copilot_studio",
            help="Target Microsoft Copilot provider (default: copilot_studio)",
        )
        p.add_argument(
            "--auth-mode",
            choices=[
                "token",
                "az_cli",
                "pac_cli",
                "entra_interactive",
                "entra_device_code",
                "entra_client_credentials",
            ],
            default=None,
            help="Microsoft auth mode override (default: configured ms_copilot_auth_mode)",
        )
        p.add_argument("--tenant-id", default=None, help="Microsoft Entra ID tenant ID (or organizations/common)")
        p.add_argument("--client-id", default=None, help="Microsoft Entra ID application (client) ID")
        p.add_argument("--client-secret", default=None, help="Entra ID confidential client secret")
        p.add_argument(
            "--client-cert",
            default=None,
            help="Path to X.509 PEM certificate + private key file for confidential client auth",
        )
        p.add_argument(
            "--account",
            default=None,
            help="Preferred Entra account (UPN) to select from cache or hint on interactive sign-in",
        )
        p.add_argument("--scope", default=None, help="Explicit OAuth2 scope(s) to request")
        p.add_argument("--authority-host", default=None, help="Entra authority host (default: https://login.microsoftonline.com)")
        p.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    llm_auth_status = llm_auth_sub.add_parser("status", help="Inspect current Microsoft Entra ID auth status")
    _add_ms_auth_args(llm_auth_status)

    llm_auth_login = llm_auth_sub.add_parser("login", help="Sign in via Entra PKCE, device code, client credentials, az, or pac CLI")
    _add_ms_auth_args(llm_auth_login)
    llm_auth_login.add_argument(
        "--no-browser",
        action="store_true",
        default=False,
        help="Print the Entra authorization URL without launching a local browser window",
    )

    llm_auth_accounts = llm_auth_sub.add_parser("accounts", help="List cached Microsoft Entra ID accounts")
    llm_auth_accounts.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    llm_auth_logout = llm_auth_sub.add_parser("logout", help="Clear cached Microsoft Entra ID tokens")
    llm_auth_logout.add_argument(
        "--account",
        default=None,
        help="Remove only this Entra account UPN from cache (default: sign out all accounts)",
    )
    llm_auth_logout.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    # 8. Per-user settings & profile management subcommands
    settings_parser = subparsers.add_parser(
        "settings",
        help="Manage per-user saved credentials, tool settings, and named profiles",
    )
    settings_parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="JSON output",
    )
    settings_sub = settings_parser.add_subparsers(dest="settings_command")

    p_set_path = settings_sub.add_parser("path", help="Show the resolved per-user settings file path and status")
    p_set_path.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_set_show = settings_sub.add_parser("show", help="Display effective settings and value sources")
    p_set_show.add_argument("--reveal", action="store_true", default=False, help="Reveal secret tokens/passwords")
    p_set_show.add_argument("--profile", default=None, help="Inspect a specific settings profile")
    p_set_show.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_set_set = settings_sub.add_parser("set", help="Save a credential or setting to your per-user profile")
    p_set_set.add_argument("key", help="Setting key or env var alias (e.g. rf_api_token or RF_API_TOKEN)")
    p_set_set.add_argument("value", help="Value to persist")
    p_set_set.add_argument("--profile", default=None, help="Target settings profile (default: active)")
    p_set_set.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without saving")
    p_set_set.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_set_unset = settings_sub.add_parser("unset", help="Remove a saved setting from a profile")
    p_set_unset.add_argument("key", help="Setting key or env var alias to remove")
    p_set_unset.add_argument("--profile", default=None, help="Target settings profile (default: active)")
    p_set_unset.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without saving")
    p_set_unset.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_set_imp = settings_sub.add_parser("import-env", help="Import currently set environment variables into saved settings")
    p_set_imp.add_argument("--profile", default=None, help="Target settings profile (default: active)")
    p_set_imp.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without saving")
    p_set_imp.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_set_profs = settings_sub.add_parser("profiles", help="List available settings profiles")
    p_set_profs.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_set_use = settings_sub.add_parser("use", help="Switch the active settings profile")
    p_set_use.add_argument("profile", help="Profile name to activate")
    p_set_use.add_argument(
        "--no-create",
        action="store_true",
        default=False,
        help="Fail if the profile does not already exist",
    )
    p_set_use.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without saving")
    p_set_use.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_set_del = settings_sub.add_parser("delete-profile", help="Delete a non-default settings profile")
    p_set_del.add_argument("profile", help="Profile name to delete")
    p_set_del.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without saving")
    p_set_del.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_set_reset = settings_sub.add_parser("reset", help="Clear saved values in a settings profile (all, by --category, or by --key)")
    p_set_reset.add_argument("--profile", default=None, help="Target profile to reset (default: active)")
    p_set_reset.add_argument("--key", action="append", default=[], help="Reset specific setting key or ENV alias (repeatable)")
    p_set_reset.add_argument("--category", default=None, help="Reset all settings in a category (e.g. recorded_future, osint, ai)")
    p_set_reset.add_argument("--yes", action="store_true", default=False, help="Approve clearing saved profile values")
    p_set_reset.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without modifying")
    p_set_reset.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_set_enc = settings_sub.add_parser(
        "encrypt",
        help="Encrypt plaintext settings.json or switch between OS keystore and master passphrase mode",
    )
    p_set_enc.add_argument(
        "--mode",
        choices=list(SUPPORTED_ENCRYPTION_MODES),
        default=None,
        help="Encryption mode: 'os_keystore' (auto-unlock) or 'passphrase' (Master Passphrase)",
    )
    p_set_enc.add_argument(
        "--passphrase",
        action="store_true",
        default=False,
        help="Shortcut for --mode passphrase (prompts interactively or reads SOCLENS_SETTINGS_PASSPHRASE)",
    )
    p_set_enc.add_argument(
        "--passphrase-env",
        default=None,
        help="Environment variable holding the target master passphrase (for non-interactive use)",
    )
    p_set_enc.add_argument(
        "--current-passphrase-env",
        default=None,
        help="Environment variable holding the current master passphrase when switching from passphrase mode",
    )
    p_set_enc.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without modifying")
    p_set_enc.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_set_unlock = settings_sub.add_parser(
        "unlock",
        help="Verify and unlock a passphrase-encrypted settings.json file",
    )
    p_set_unlock.add_argument(
        "--passphrase-env",
        default=None,
        help="Environment variable holding the master passphrase",
    )
    p_set_unlock.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_set_lock = settings_sub.add_parser(
        "lock",
        help="Clear cached decryption keys from memory and report settings lock status",
    )
    p_set_lock.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_set_rekey = settings_sub.add_parser(
        "rekey",
        help="Rotate the AES-256-GCM data encryption key (and optionally passphrase or OS master KEK)",
    )
    p_set_rekey.add_argument(
        "--new-passphrase",
        action="store_true",
        default=False,
        help="Prompt for a new master passphrase (or read --new-passphrase-env)",
    )
    p_set_rekey.add_argument(
        "--rotate-kek",
        action="store_true",
        default=False,
        help="Also generate a brand-new OS keystore / keyfile master key-wrapping key",
    )
    p_set_rekey.add_argument(
        "--passphrase-env",
        default=None,
        help="Environment variable holding the current master passphrase",
    )
    p_set_rekey.add_argument(
        "--new-passphrase-env",
        default=None,
        help="Environment variable holding the new master passphrase",
    )
    p_set_rekey.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without modifying")
    p_set_rekey.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    # 9. Secret manager / PAM integration subcommands
    secrets_parser = subparsers.add_parser(
        "secrets",
        help="Test, browse, map, and hydrate credentials from an external secret manager / PAM",
    )
    secrets_parser.add_argument(
        "--provider",
        choices=[p for p in SUPPORTED_SECRET_PROVIDERS if p != "none"],
        default=None,
        help="Override configured secret store provider",
    )
    secrets_parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="JSON output",
    )
    secrets_sub = secrets_parser.add_subparsers(dest="secrets_command")

    p_sec_test = secrets_sub.add_parser("test", help="Verify secret store connectivity and auth")
    p_sec_test.add_argument(
        "--provider",
        choices=[p for p in SUPPORTED_SECRET_PROVIDERS if p != "none"],
        default=argparse.SUPPRESS,
        help="Override configured secret store provider",
    )
    p_sec_test.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_sec_list = secrets_sub.add_parser("list", help="Search/list selectable secret entries")
    p_sec_list.add_argument("--search", default="", help="Optional substring filter")
    p_sec_list.add_argument("--limit", type=int, default=100, help="Maximum entries (default: 100)")
    p_sec_list.add_argument(
        "--provider",
        choices=[p for p in SUPPORTED_SECRET_PROVIDERS if p != "none"],
        default=argparse.SUPPRESS,
        help="Override configured secret store provider",
    )
    p_sec_list.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_sec_fields = secrets_sub.add_parser("fields", help="Inspect available fields for a secret/item ID")
    p_sec_fields.add_argument("secret_id", help="Secret ID, Vault path, or canonical vault reference")
    p_sec_fields.add_argument(
        "--reveal",
        action="store_true",
        default=False,
        help="Fetch and display plaintext field values (masked by default)",
    )
    p_sec_fields.add_argument(
        "--provider",
        choices=[p for p in SUPPORTED_SECRET_PROVIDERS if p != "none"],
        default=argparse.SUPPRESS,
        help="Override configured secret store provider",
    )
    p_sec_fields.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_sec_map = secrets_sub.add_parser("map", help="Bind a SOCLens secret setting key to a vault reference")
    p_sec_map.add_argument("setting_key", help="Secret-managed setting key or env alias (e.g. rf_api_token)")
    p_sec_map.add_argument("vault_ref", help="Canonical vault reference (<provider>:<item_id>:<field_key>)")
    p_sec_map.add_argument("--profile", default=None, help="Target settings profile (default: active)")
    p_sec_map.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without saving")
    p_sec_map.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_sec_unmap = secrets_sub.add_parser("unmap", help="Remove a vault reference mapping for a setting key")
    p_sec_unmap.add_argument("setting_key", help="Secret-managed setting key or env alias")
    p_sec_unmap.add_argument("--profile", default=None, help="Target settings profile (default: active)")
    p_sec_unmap.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without saving")
    p_sec_unmap.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_sec_pull = secrets_sub.add_parser("pull", help="Hydrate mapped secrets into process-local memory")
    p_sec_pull.add_argument("--force", action="store_true", default=False, help="Re-hydrate session overrides")
    p_sec_pull.add_argument(
        "--overwrite-existing",
        action="store_true",
        default=False,
        help="Hydrate even when shell environment variables are set",
    )
    p_sec_pull.add_argument(
        "--provider",
        choices=[p for p in SUPPORTED_SECRET_PROVIDERS if p != "none"],
        default=argparse.SUPPRESS,
        help="Override configured secret store provider",
    )
    p_sec_pull.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS, help="Preview without fetching")
    p_sec_pull.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    # 10. Database setup, Admin password, and DB source-of-record management
    db_parser = subparsers.add_parser(
        "db",
        help="Initialize database schema, configure Admin password, and push AI Policy to DB",
    )
    db_parser.add_argument("--workspace", default=None, help="Workspace directory override")
    db_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
    db_sub = db_parser.add_subparsers(dest="db_command")

    p_db_setup = db_sub.add_parser("setup", help="Initialize DB schema and optionally configure Admin password")
    p_db_setup.add_argument("--admin-password", dest="admin_password", default=None, help="Initial Admin password (min 20 chars)")
    p_db_setup.add_argument("--workspace", default=None, help="Workspace directory override")
    p_db_setup.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_db_pw = db_sub.add_parser("set-admin-password", help="Set or rotate the DB-backed Admin password")
    p_db_pw.add_argument("--password", default=None, help="Admin password (min 20 chars; prompts securely if omitted)")
    p_db_pw.add_argument("--workspace", default=None, help="Workspace directory override")
    p_db_pw.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_db_status = db_sub.add_parser("status", help="Inspect DB schema, Admin password status, and AI Policy source")
    p_db_status.add_argument("--workspace", default=None, help="Workspace directory override")
    p_db_status.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_db_push_pol = db_sub.add_parser("push-ai-policy", help="Push local AI Policy to DB as Admin source of record")
    p_db_push_pol.add_argument("--workspace", default=None, help="Workspace directory override")
    p_db_push_pol.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    # 11. DB-derived Mock RF & S1 API Lab subcommands
    mock_parser = subparsers.add_parser(
        "mock-api",
        help="Generate and run configurable, sanitized fake RF & SentinelOne API servers from DB data",
    )
    mock_parser.add_argument("--workspace", default=None, help="Workspace directory override")
    mock_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")
    mock_sub = mock_parser.add_subparsers(dest="mock_command")

    p_mock_gen = mock_sub.add_parser("generate", help="Synthesize sanitized mock RF & S1 data from current DB")
    p_mock_gen.add_argument("--source-profile", default=None, help="Read source DB from named profile instead of active DB")
    p_mock_gen.add_argument("--live-shift", action=argparse.BooleanOptionalAction, default=True, help="Shift timestamps so data appears live/recent")
    p_mock_gen.add_argument("--force-open", action=argparse.BooleanOptionalAction, default=False, help="Reset statuses to New/Unresolved for closeout tests")
    p_mock_gen.add_argument("--workspace", default=None, help="Workspace directory override")
    p_mock_gen.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_mock_status = mock_sub.add_parser("status", help="Inspect current mock API config, counts, and leak audit")
    p_mock_status.add_argument("--workspace", default=None, help="Workspace directory override")
    p_mock_status.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_mock_serve = mock_sub.add_parser("serve", help="Run configurable fake RF & S1 HTTP API servers in foreground")
    p_mock_serve.add_argument("--rf-port", type=int, default=None, help="Recorded Future mock server port (0 = auto)")
    p_mock_serve.add_argument("--s1-port", type=int, default=None, help="SentinelOne mock server port (0 = auto)")
    p_mock_serve.add_argument("--rf-token", default=None, help="Custom Recorded Future mock API token")
    p_mock_serve.add_argument("--s1-token", default=None, help="Custom SentinelOne mock API token")
    p_mock_serve.add_argument("--no-auth", action="store_true", default=False, help="Disable API token enforcement on mock endpoints")
    p_mock_serve.add_argument("--latency-ms", type=int, default=None, help="Simulated response latency in milliseconds")
    p_mock_serve.add_argument("--from-db", action="store_true", default=False, help="Regenerate dataset from DB before serving")
    p_mock_serve.add_argument("--source-profile", default=None, help="Source DB profile when regenerating")
    p_mock_serve.add_argument("--live-shift", action=argparse.BooleanOptionalAction, default=None, help="Shift timestamps to live UTC")
    p_mock_serve.add_argument("--force-open", action=argparse.BooleanOptionalAction, default=None, help="Reset statuses to New/Unresolved")
    p_mock_serve.add_argument("--apply-profile", default=None, help="Configure named isolated profile (e.g. 'mock-lab') pointing at these mock endpoints")
    p_mock_serve.add_argument("--workspace", default=None, help="Workspace directory override")
    p_mock_serve.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_mock_apply = mock_sub.add_parser("apply-profile", help="Configure an isolated SOCLens profile pointing RF & S1 at mock endpoints")
    p_mock_apply.add_argument("--profile", default="mock-lab", help="Target profile name (default: mock-lab)")
    p_mock_apply.add_argument("--rf-port", type=int, default=18443, help="Configured RF mock port to save into profile (default: 18443)")
    p_mock_apply.add_argument("--s1-port", type=int, default=18444, help="Configured S1 mock port to save into profile (default: 18444)")
    p_mock_apply.add_argument("--rf-token", default=None, help="Custom Recorded Future mock API token")
    p_mock_apply.add_argument("--s1-token", default=None, help="Custom SentinelOne mock API token")
    p_mock_apply.add_argument("--pg-db", default=None, help="Use a dedicated isolated PostgreSQL database (e.g. 'soclens_mock') instead of SQLite")
    p_mock_apply.add_argument("--pg-host", default=None, help="PostgreSQL host for --pg-db (defaults to active profile or 127.0.0.1)")
    p_mock_apply.add_argument("--pg-port", type=int, default=None, help="PostgreSQL port for --pg-db (defaults to active profile or 5433)")
    p_mock_apply.add_argument("--pg-user", default=None, help="PostgreSQL user for --pg-db")
    p_mock_apply.add_argument("--pg-password", default=None, help="PostgreSQL password for --pg-db")
    p_mock_apply.add_argument("--pg-ssl-mode", default=None, help="PostgreSQL SSL mode for --pg-db")
    p_mock_apply.add_argument("--auto-start", action=argparse.BooleanOptionalAction, default=None, help="Auto-start mock endpoints when launching 'soclens web'")
    p_mock_apply.add_argument("--no-isolate-db", action="store_true", default=False, help="Do not configure isolated DB for the test profile")
    p_mock_apply.add_argument("--no-switch", action="store_true", default=False, help="Save profile without making it active")
    p_mock_apply.add_argument("--workspace", default=None, help="Workspace directory override")
    p_mock_apply.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_mock_restore = mock_sub.add_parser("restore-profile", help="Switch active profile back from the isolated mock test profile")
    p_mock_restore.add_argument("--target", default=None, help="Profile name to restore (default: previous active or 'default')")
    p_mock_restore.add_argument("--workspace", default=None, help="Workspace directory override")
    p_mock_restore.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Run self-diagnostic checks for database schema, settings encryption, TLS, and integrations",
    )
    doctor_parser.add_argument("--workspace", default=None, help="Workspace directory override")
    doctor_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    _attach_ssl_flags_recursive(parser)
    return parser


def _attach_ssl_flags_recursive(
    parser: argparse.ArgumentParser,
    _seen: set[int] | None = None,
) -> None:
    """Attach global flags to all subparsers so flags work before or after subcommands."""
    if _seen is None:
        _seen = {id(parser)}
    for action in getattr(parser, "_actions", ()):
        choices = getattr(action, "choices", None)
        if not isinstance(choices, dict):
            continue
        for subparser in choices.values():
            if not isinstance(subparser, argparse.ArgumentParser):
                continue
            sub_id = id(subparser)
            if sub_id in _seen:
                continue
            _seen.add(sub_id)
            opt_actions = getattr(subparser, "_option_string_actions", {})
            if "--insecure" not in opt_actions and "-k" not in opt_actions:
                subparser.add_argument(
                    "-k",
                    "--insecure",
                    "--no-verify-ssl",
                    dest="insecure",
                    action="store_true",
                    default=argparse.SUPPRESS,
                    help=argparse.SUPPRESS,
                )
            if "--ca-bundle" not in opt_actions:
                subparser.add_argument(
                    "--ca-bundle",
                    dest="ca_bundle",
                    default=argparse.SUPPRESS,
                    help=argparse.SUPPRESS,
                )
            if "--no-secret-store" not in opt_actions:
                subparser.add_argument(
                    "--no-secret-store",
                    dest="no_secret_store",
                    action="store_true",
                    default=argparse.SUPPRESS,
                    help=argparse.SUPPRESS,
                )
            if "--admin" not in opt_actions:
                subparser.add_argument(
                    "--admin",
                    dest="admin",
                    action="store_true",
                    default=argparse.SUPPRESS,
                    help=argparse.SUPPRESS,
                )
            if "--json" not in opt_actions:
                subparser.add_argument(
                    "--json",
                    dest="json",
                    action="store_true",
                    default=argparse.SUPPRESS,
                    help=argparse.SUPPRESS,
                )
            if "--dry-run" not in opt_actions:
                subparser.add_argument(
                    "--dry-run",
                    dest="dry_run",
                    action="store_true",
                    default=argparse.SUPPRESS,
                    help=argparse.SUPPRESS,
                )
            _attach_ssl_flags_recursive(subparser, _seen)

