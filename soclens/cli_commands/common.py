"""Shared CLI formatting, CSV entity loading, delta sync, and error helpers."""

from __future__ import annotations

import argparse
import contextlib
import csv
import io
import json
import logging
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from soclens.agent.audit import redact_sensitive_data
from soclens.connectors.recorded_future import (
    RecordedFutureAuthError,
    RecordedFutureError,
    RecordedFutureRateLimitError,
)
from soclens.connectors.sentinelone import (
    SentinelOneAuthError,
    SentinelOneError,
    SentinelOneRateLimitError,
)
from soclens.connectors.splunk_es import (
    SplunkESError,
)
from soclens.core_config.config import (
    get_auto_approve,
)
from soclens.core_config.settings import (
    SettingsCryptoError,
    SettingsLockedError,
)
from soclens.secret_stores import (
    SecretStoreError,
)

logger = logging.getLogger("soclens.cli")

def _cli_mod() -> Any:
    import soclens.cli as _c

    return _c

def _stdin_is_tty() -> bool:
    return bool(sys.stdin is not None and sys.stdin.isatty())

_NEGATIVE_VALUE_FLAGS = frozenset(
    {
        "--earliest",
        "--latest",
        "--earliest-time",
        "--latest-time",
        "--days",
        "--concurrency",
        "--timeout",
        "--interval",
        "--max-runs",
        "--grace-failures",
        "--timeframe",
        "--links-timeframe",
        "--published",
        "--from",
        "--to",
        "--start-date",
        "--end-date",
    }
)

_RF_API_CATALOG: tuple[dict[str, str], ...] = (
    {
        "family": "Lists & Watchlists",
        "base_path": "/list/*",
        "auth": "X-RFToken",
        "cli": "soclens watchlist {list,create,info,status,entities,add,remove,sync,export,tags,replace-tags,text-entries,sync-logos,validate-logos,brand-issues}",
    },
    {
        "family": "Entity Match & Lookup",
        "base_path": "/entity-match/*",
        "auth": "X-RFToken",
        "cli": "soclens rf entity-match <name> | soclens rf entity-lookup <id>",
    },
    {
        "family": "Connect API v2 & Extensions",
        "base_path": "/v2/{ip,domain,hash,url,vulnerability,malware,company}/*",
        "auth": "X-RFToken",
        "cli": "soclens rf {lookup,company,risklist,riskrules,search,fields,extension}",
    },
    {
        "family": "SOAR API v3",
        "base_path": "/soar/v3/{enrichment,triage/contexts}",
        "auth": "X-RFToken",
        "cli": "soclens rf {enrich,triage,contexts}",
    },
    {
        "family": "Detection Rules (Sigma/YARA/Snort)",
        "base_path": "/detection-rule/*",
        "auth": "X-RFToken",
        "cli": "soclens sigma | soclens research rules",
    },
    {
        "family": "Playbook Alerts (Brand/DRP)",
        "base_path": "/playbook-alert/*",
        "auth": "X-RFToken",
        "cli": "soclens rf playbook-alerts",
    },
    {
        "family": "Alerts v3 & v2",
        "base_path": "/alert/{v3,v2/rule,v2/update}",
        "auth": "X-RFToken",
        "cli": "soclens rf alerts | soclens research rules --alert-rules",
    },
    {
        "family": "Cases",
        "base_path": "/case/*",
        "auth": "X-RFToken",
        "cli": "soclens rf cases",
    },
    {
        "family": "Recorded Future Sandbox v0",
        "base_path": "sandbox.recordedfuture.com/api/v0/*",
        "auth": "Authorization: Bearer",
        "cli": "soclens rf sandbox | soclens research sandbox",
    },
    {
        "family": "Links Graph",
        "base_path": "/links/*",
        "auth": "X-RFToken",
        "cli": "soclens research links",
    },
    {
        "family": "Analyst Notes",
        "base_path": "/analyst-note/*",
        "auth": "X-RFToken",
        "cli": "soclens research notes",
    },
    {
        "family": "Threat Maps & Threat Actors",
        "base_path": "/threat/*",
        "auth": "X-RFToken",
        "cli": "soclens research actors | soclens research malware --map",
    },
    {
        "family": "Malware Intelligence",
        "base_path": "/malware-intelligence/v1/*",
        "auth": "X-RFToken",
        "cli": "soclens research malware",
    },
    {
        "family": "Risk History & Active Rules",
        "base_path": "/risk/*",
        "auth": "X-RFToken",
        "cli": "soclens research risk",
    },
    {
        "family": "Identity Intelligence",
        "base_path": "/identity/*",
        "auth": "X-RFToken",
        "cli": "soclens research identity",
    },
    {
        "family": "Collective Insights",
        "base_path": "/collective-insights/*",
        "auth": "X-RFToken",
        "cli": "soclens research collective-insights",
    },
    {
        "family": "Fusion v3",
        "base_path": "/fusion/v3/*",
        "auth": "X-RFToken",
        "cli": "soclens research fusion",
    },
    {
        "family": "Autonomous Threat Operations (ATO)",
        "base_path": "/autonomous-threat-operations/v1/*",
        "auth": "X-RFToken",
        "cli": "soclens research ato",
    },
    {
        "family": "STIX / TAXII 2.1",
        "base_path": "/taxii2/*",
        "auth": "Basic :token",
        "cli": "soclens research taxii2",
    },
    {
        "family": "Attack Surface Intelligence (ASI)",
        "base_path": "api.securitytrails.com/v2/*",
        "auth": "apikey",
        "cli": "soclens research asi",
    },
    {
        "family": "Payment Fraud Intelligence (PFI)",
        "base_path": "pfi.regemini.com/api/v1/*",
        "auth": "X-RFToken",
        "cli": "soclens research pfi",
    },
    {
        "family": "RiskRecon",
        "base_path": "api.riskrecon.com/v1/*",
        "auth": "Authorization: Bearer",
        "cli": "soclens research riskrecon",
    },
)


def clear_screen() -> None:
    """Clear the terminal safely using ANSI escape sequences."""
    print("\033[2J\033[H", end="", flush=True)


def format_context(context: dict[str, Any] | None) -> str:
    """Format a watchlist entity context mapping into a concise display string."""
    if not context:
        return "N/A"
    return ", ".join(f"{k}: {v}" for k, v in context.items())


def is_auto_approved() -> bool:
    """Return True when ``SOCLENS_AUTO_APPROVE`` or saved setting permits non-interactive mutations."""
    return get_auto_approve()


def _emit_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, default=str))


def _mutation_succeeded(result: Any) -> bool:
    if isinstance(result, dict):
        status = str(result.get("result", "ok")).strip().lower()
        return status not in {"error", "failed", "failure"}
    return bool(result)


def _resolve_write_dry_run(args: argparse.Namespace, global_dry_run: bool) -> tuple[bool, bool]:
    """Return ``(effective_dry_run, auto_approve_downgraded)`` for mutating CLI commands."""
    explicit_dry = bool(global_dry_run or getattr(args, "dry_run", False))
    if explicit_dry:
        return True, False
    if not is_auto_approved():
        return True, True
    return False, False


def _run_quiet_if_json(use_json: bool, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run helper functions that print prose, suppressing stdout when ``--json`` is active."""
    if not use_json:
        return fn(*args, **kwargs)
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        return fn(*args, **kwargs)


def _split_csv_arg(values: list[str] | str | None) -> list[str]:
    if not values:
        return []
    raw_items = [values] if isinstance(values, str) else values
    out: list[str] = []
    for item in raw_items:
        for part in str(item).split(","):
            cleaned = part.strip()
            if cleaned:
                out.append(cleaned)
    return out


def _collect_iocs_from_args(args: argparse.Namespace) -> dict[str, list[str]]:
    iocs: dict[str, list[str]] = {}
    mapping = (
        ("ip", getattr(args, "ip", None)),
        ("domain", getattr(args, "domain", None)),
        ("hash", getattr(args, "hash", None)),
        ("url", getattr(args, "url", None)),
        ("vulnerability", getattr(args, "vulnerability", None)),
    )
    for key, raw in mapping:
        parsed = _split_csv_arg(raw)
        if parsed:
            iocs[key] = parsed
    return iocs


def load_csv_entities(
    csv_path: str | Path,
    default_type: str = "InternetDomainName",
) -> list[dict[str, str]]:
    """Load target watchlist entities from a CSV file with flexible header detection."""
    path = Path(csv_path).expanduser()
    if not path.is_file():
        print(f"[-] CSV file not found: {path}", file=sys.stderr)
        return []

    entities: list[dict[str, str]] = []
    try:
        with path.open(mode="r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.reader(fh)
            first_row = next(reader, None)
            if not first_row:
                return []

            is_header = False
            id_idx = 0
            type_idx = -1

            lower_headers = [h.strip().lower() for h in first_row]
            header_keywords = {
                "name",
                "type",
                "id",
                "entity id",
                "entity_id",
                "context",
                "value",
                "entity_name",
                "domain",
            }
            if any(h in header_keywords for h in lower_headers):
                is_header = True
                for opt in ("entity id", "entity_id", "id", "name", "value", "domain"):
                    if opt in lower_headers:
                        id_idx = lower_headers.index(opt)
                        break
                for opt in ("type", "entity_type", "entity type"):
                    if opt in lower_headers:
                        type_idx = lower_headers.index(opt)
                        break

            def _process_row(row: list[str]) -> dict[str, str] | None:
                if not row or len(row) <= id_idx:
                    return None
                val = row[id_idx].strip()
                if not val:
                    return None
                if val.lower() in (
                    "domain",
                    "domain name",
                    "domain_name",
                    "entity",
                    "entity name",
                    "entity_id",
                    "entity id",
                    "name",
                    "type",
                    "id",
                    "context",
                    "value",
                ):
                    return None

                val_type = default_type
                if type_idx != -1 and len(row) > type_idx:
                    val_type = row[type_idx].strip() or default_type

                if ":" in val:
                    prefix, remainder = val.split(":", 1)
                    prefix_map = {
                        "hash": "Hash",
                        "ip": "IPAddress",
                        "domain": "InternetDomainName",
                        "idn": "InternetDomainName",
                        "vulnerability": "Vulnerability",
                        "cve": "Vulnerability",
                    }
                    if prefix.lower() in prefix_map:
                        val = remainder.strip()
                        val_type = prefix_map[prefix.lower()]

                return {"name": val, "type": val_type}

            if not is_header:
                first_item = _process_row(first_row)
                if first_item:
                    entities.append(first_item)

            for row in reader:
                item = _process_row(row)
                if item:
                    entities.append(item)
    except Exception as exc:
        print(f"[-] Error reading CSV file '{path}': {exc}", file=sys.stderr)
        return []

    return entities


def execute_delta_sync(
    client: Any,
    list_id: str,
    csv_path: str | Path,
    entity_type: str,
    dry_run: bool = False,
    interactive: bool = False,
    force_remove: bool = False,
) -> bool:
    """Delta-sync entities from a CSV file into a Recorded Future watchlist."""
    new_entities = _cli_mod().load_csv_entities(csv_path, default_type=entity_type)
    if not new_entities:
        print("[-] No valid entities loaded from CSV. Aborting sync.", file=sys.stderr)
        return False

    print(f"[*] Starting delta sync from '{csv_path}' to watchlist '{list_id}'...")
    print(f"[*] Default Entity Type: {entity_type}")
    print(f"[*] Read {len(new_entities)} target entity/entities from CSV.")
    if dry_run:
        print("[*] DRY RUN MODE ENABLED. No changes will be written to the API.")

    existing_entries = client.get_watchlist_entities(list_id)
    existing_map: dict[str, dict[str, Any]] = {}
    for entry in existing_entries:
        ent = entry.get("entity", {}) or {}
        name = str(ent.get("name", "")).strip().lower()
        ent_id = str(ent.get("id", "")).strip().lower()
        if name:
            existing_map[name] = entry
        if ent_id:
            existing_map[ent_id] = entry

    print(f"[*] Watchlist currently contains {len(existing_entries)} entity/entities.")

    new_set = {item["name"].strip().lower() for item in new_entities}
    to_add = [item for item in new_entities if item["name"].strip().lower() not in existing_map]

    to_remove: list[dict[str, Any]] = []
    for entry in existing_entries:
        ent = entry.get("entity", {}) or {}
        name = str(ent.get("name", "")).strip().lower()
        ent_id = str(ent.get("id", "")).strip().lower()
        in_new_set = (name in new_set) or (ent_id in new_set)
        if not in_new_set:
            ctx = entry.get("context", {}) or {}
            if force_remove or ctx.get("source") == "automated-watchlist-manager":
                to_remove.append(ent)

    print(f"[*] Delta calculated: {len(to_add)} to add, {len(to_remove)} to remove.")

    if interactive and not dry_run:
        if to_add:
            print("\nEntities to ADD:")
            for item in to_add:
                print(f"  + {item['name']} ({item['type']})")
        if to_remove:
            print("\nEntities to REMOVE:")
            for ent in to_remove:
                print(f"  - {ent.get('name')} (ID: {ent.get('id')})")

        confirm1 = input("\nApply these changes to the watchlist? (y/N): ").strip().lower()
        if confirm1 != "y":
            print("[-] Sync cancelled.")
            return False

        confirm2 = input("WARNING: This will affect the entire watchlist. Type 'CONFIRM' to proceed: ").strip()
        if confirm2 != "CONFIRM":
            print("[-] Sync cancelled.")
            return False

    removed_count = 0
    for ent in to_remove:
        if dry_run:
            print(f"[DRY-RUN] Would remove entity '{ent.get('name')}' (ID: {ent.get('id')})")
            removed_count += 1
        else:
            res = client.remove_entity(list_id, str(ent.get("id", "")))
            if _mutation_succeeded(res):
                print(f"[+] Removed entity '{ent.get('name')}'")
                removed_count += 1

    added_count = 0
    for item in to_add:
        name = item["name"]
        val_type = item["type"]
        if dry_run:
            print(f"[DRY-RUN] Would add entity '{name}' (Type: {val_type})")
            added_count += 1
        else:
            context = {
                "annotation": "Automated sync: Bulk replace from CSV",
                "source": "automated-watchlist-manager",
                "sync_time": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            res = client.add_entity(list_id, val_type, name, context=context)
            if _mutation_succeeded(res):
                print(f"[+] Added entity '{name}' (Type: {val_type})")
                added_count += 1

    if dry_run:
        print(
            f"[+] Dry Run finished. Would have added: {added_count}/{len(to_add)}, "
            f"removed: {removed_count}/{len(to_remove)}"
        )
    else:
        print(
            f"[+] Sync finished. Added: {added_count}/{len(to_add)}, "
            f"Removed: {removed_count}/{len(to_remove)}"
        )
    return True


def _preprocess_negative_args(raw_args: list[str]) -> list[str]:
    """Attach negative numeric/relative time values to known options via ``--flag=val``."""
    processed: list[str] = []
    idx = 0
    while idx < len(raw_args):
        arg = raw_args[idx]
        if arg in _NEGATIVE_VALUE_FLAGS and idx + 1 < len(raw_args):
            next_arg = raw_args[idx + 1]
            if next_arg.startswith("-") and not next_arg.startswith("--"):
                processed.append(f"{arg}={next_arg}")
                idx += 2
                continue
        processed.append(arg)
        idx += 1
    return processed


def _emit_cli_error(exc: Exception, *, use_json: bool) -> None:
    safe_msg = str(redact_sensitive_data(str(exc)))
    if isinstance(exc, SecretStoreError):
        sec_payload: dict[str, Any] = redact_sensitive_data(
            {
                "error": safe_msg,
                "provider": exc.provider,
                "status_code": exc.status_code,
                "endpoint": exc.endpoint,
                "reason": exc.reason,
                "type": type(exc).__name__,
            }
        )
        if use_json:
            print(json.dumps(sec_payload, indent=2, default=str), file=sys.stderr)
        else:
            print(f"[-] Secret Store error ({exc.provider or 'unknown'}): {safe_msg}", file=sys.stderr)
        return

    if isinstance(exc, SplunkESError):
        es_payload: dict[str, Any] = redact_sensitive_data(
            {
                "error": safe_msg,
                "status_code": exc.status_code,
                "endpoint": exc.endpoint,
                "messages": exc.messages,
                "type": type(exc).__name__,
            }
        )
        if use_json:
            print(json.dumps(es_payload, indent=2, default=str), file=sys.stderr)
        else:
            print(f"[-] Splunk ES error: {safe_msg}", file=sys.stderr)
        return

    if isinstance(exc, RecordedFutureError):
        payload: dict[str, Any] = {
            "error": safe_msg,
            "status_code": exc.status_code,
            "trace_id": exc.trace_id,
            "reason": exc.reason,
            "endpoint": exc.endpoint,
        }
        if isinstance(exc, RecordedFutureAuthError):
            payload["permission_type"] = exc.permission_type
        if isinstance(exc, RecordedFutureRateLimitError):
            payload["retry_after"] = exc.retry_after
        payload = redact_sensitive_data(payload)
        if use_json:
            print(json.dumps(payload, indent=2, default=str), file=sys.stderr)
        else:
            trace_note = f" [trace_id={exc.trace_id}]" if exc.trace_id else ""
            print(f"[-] Recorded Future API error{trace_note}: {safe_msg}", file=sys.stderr)
        return

    if isinstance(exc, SentinelOneError):
        s1_payload: dict[str, Any] = {
            "error": safe_msg,
            "status_code": exc.status_code,
            "endpoint": exc.endpoint,
            "errors": exc.errors,
        }
        if isinstance(exc, SentinelOneAuthError):
            s1_payload["reason"] = exc.reason
        if isinstance(exc, SentinelOneRateLimitError):
            s1_payload["retry_after"] = exc.retry_after
        s1_payload = redact_sensitive_data(s1_payload)
        if use_json:
            print(json.dumps(s1_payload, indent=2, default=str), file=sys.stderr)
        else:
            print(f"[-] SentinelOne API error: {safe_msg}", file=sys.stderr)
        return

    if isinstance(exc, SettingsCryptoError):
        crypto_payload: dict[str, Any] = {
            "error": safe_msg,
            "type": type(exc).__name__,
            "locked": isinstance(exc, SettingsLockedError),
        }
        if isinstance(exc, SettingsLockedError):
            crypto_payload["hint"] = (
                "Set SOCLENS_SETTINGS_PASSPHRASE (or SOCLENS_SETTINGS_PASSPHRASE_FILE) "
                "or run interactively to unlock."
            )
        crypto_payload = redact_sensitive_data(crypto_payload)
        if use_json:
            print(json.dumps(crypto_payload, indent=2), file=sys.stderr)
        else:
            print(f"[-] Settings encryption error: {safe_msg}", file=sys.stderr)
        return

    if use_json:
        print(json.dumps({"error": safe_msg, "type": type(exc).__name__}), file=sys.stderr)
    else:
        print(f"[-] Error: {safe_msg}", file=sys.stderr)


def _build_rf_client(args: argparse.Namespace) -> Any:
    """Instantiate ``_cli_mod().RecordedFutureClient`` applying CLI SSL overrides when provided."""
    if bool(getattr(args, "insecure", False)):
        return _cli_mod().RecordedFutureClient(verify_ssl=False)
    ca_bundle = getattr(args, "ca_bundle", None)
    if isinstance(ca_bundle, str) and ca_bundle.strip():
        return _cli_mod().RecordedFutureClient(verify_ssl=ca_bundle.strip())
    return _cli_mod().RecordedFutureClient()

