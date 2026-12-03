"""CLI subparser definitions for settings, secrets, db, mock, and doctor commands."""

from __future__ import annotations

import argparse
from typing import Any

from soclens.core_config.settings import (
    SUPPORTED_ENCRYPTION_MODES,
    SUPPORTED_SECRET_PROVIDERS,
)


def register_admin_settings_db_parsers(subparsers: Any) -> None:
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
    p_sec_fields.add_argument(
        "item_id",
        metavar="secret_id",
        help="Secret ID, Vault path, or canonical vault reference",
    )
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

    p_db_migrate = db_sub.add_parser("migrate", help="Run programmatic Alembic database schema migrations to head")
    p_db_migrate.add_argument("--target", default="head", help="Target Alembic revision (default: head)")
    p_db_migrate.add_argument("--workspace", default=None, help="Workspace directory override")
    p_db_migrate.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_db_current = db_sub.add_parser("current", help="Show active Alembic schema revision and head status")
    p_db_current.add_argument("--workspace", default=None, help="Workspace directory override")
    p_db_current.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

    p_db_history = db_sub.add_parser("history", help="List embedded Alembic schema migration history")
    p_db_history.add_argument("--workspace", default=None, help="Workspace directory override")
    p_db_history.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="JSON output")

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

