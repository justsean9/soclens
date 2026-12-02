"""Modular CLI subparser builders for SOCLens."""

from __future__ import annotations

import argparse

from soclens.cli_commands.parsers.admin_settings_db import register_admin_settings_db_parsers
from soclens.cli_commands.parsers.llm_web_bundle import register_llm_web_bundle_parsers
from soclens.cli_commands.parsers.rf_watchlist_research import (
    register_rf_watchlist_research_parsers,
)
from soclens.cli_commands.parsers.sentinelone import register_sentinelone_parsers
from soclens.cli_commands.parsers.splunk_sigma import register_splunk_sigma_parsers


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


__all__ = [
    "_attach_ssl_flags_recursive",
    "register_admin_settings_db_parsers",
    "register_llm_web_bundle_parsers",
    "register_rf_watchlist_research_parsers",
    "register_sentinelone_parsers",
    "register_splunk_sigma_parsers",
]
