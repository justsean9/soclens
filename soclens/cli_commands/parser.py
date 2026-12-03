"""Argument parser builder for all SOCLens CLI subcommands."""

from __future__ import annotations

import argparse
import logging

try:
    from rich_argparse import RichHelpFormatter as _HelpFormatter
except ImportError:  # pragma: no cover
    _HelpFormatter = argparse.RawDescriptionHelpFormatter  # type: ignore[misc,assignment]

from soclens import __version__
from soclens.cli_commands.parsers import (
    _attach_ssl_flags_recursive,
    register_admin_settings_db_parsers,
    register_llm_web_bundle_parsers,
    register_rf_watchlist_research_parsers,
    register_sentinelone_parsers,
    register_splunk_sigma_parsers,
)

logger = logging.getLogger("soclens.cli")


def build_parser() -> argparse.ArgumentParser:
    """Build the unified CLI argument parser for ``soclens``."""
    parser = argparse.ArgumentParser(
        prog="soclens",
        description="SOCLens",
        formatter_class=_HelpFormatter,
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

    register_rf_watchlist_research_parsers(subparsers)
    register_splunk_sigma_parsers(subparsers)
    register_sentinelone_parsers(subparsers)
    register_llm_web_bundle_parsers(subparsers)
    register_admin_settings_db_parsers(subparsers)

    _attach_ssl_flags_recursive(parser)
    return parser


__all__ = ["_attach_ssl_flags_recursive", "build_parser"]
