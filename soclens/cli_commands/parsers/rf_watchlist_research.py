"""CLI subparser definitions for watchlist, rf, and research commands."""

from __future__ import annotations

import argparse
from typing import Any

from soclens.connectors.osint import OSINT_MODULES
from soclens.connectors.recorded_future import (
    LIST_TYPES,
    MALWARE_INTEL_FIELDS,
    PFI_PIPELINES,
    PLAYBOOK_CATEGORY_PATH_MAP,
)
from soclens.intel_engines.research import (
    ALL_RESEARCH_MODULES,
)
from soclens.logos.brand_sync import (
    BRAND_ROW_SORT_FIELDS,
    BRAND_SYNC_ISSUE_CATEGORIES,
    DEFAULT_STATE_FILENAME,
)


def register_rf_watchlist_research_parsers(subparsers: Any) -> None:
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
