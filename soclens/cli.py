"""Unified, cross-platform CLI entrypoint for SOCLens."""

from __future__ import annotations

import argparse
import concurrent.futures
import getpass  # noqa: F401
import io
import json
import logging
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from soclens.cli_commands.common import (
        clear_screen,
        execute_delta_sync,
        format_context,
        is_auto_approved,
        load_csv_entities,
    )
    from soclens.cli_commands.llm_splunk import (
        _build_llm_client,
        _build_splunk_client_from_args,
        _build_splunk_es_client_from_args,
    )
    from soclens.cli_commands.parser import _attach_ssl_flags_recursive, build_parser
    from soclens.cli_commands.rf_research import (
        _build_sigma_config_from_args,
    )
    from soclens.cli_commands.sentinelone import _build_s1_client
    from soclens.cli_commands.settings_secrets_db import (
        _build_secret_store_config_from_args,
    )
    from soclens.connectors.recorded_future import RecordedFutureClient
    from soclens.intel_engines.research import probe_api_capabilities, research_target
    from soclens.llm_runtime import LocalLLMClient
    from soclens.logos.brand_sync import execute_domain_brand_sync
    from soclens.ops.bundler import create_bundle

_LAZY_IMPORTS: dict[str, tuple[str, str]] = {
    "create_bundle": ("soclens.ops.bundler", "create_bundle"),
    "_build_rf_client": ("soclens.cli_commands.common", "_build_rf_client"),
    "_emit_cli_error": ("soclens.cli_commands.common", "_emit_cli_error"),
    "_emit_json": ("soclens.cli_commands.common", "_emit_json"),
    "_preprocess_negative_args": ("soclens.cli_commands.common", "_preprocess_negative_args"),
    "_run_quiet_if_json": ("soclens.cli_commands.common", "_run_quiet_if_json"),
    "clear_screen": ("soclens.cli_commands.common", "clear_screen"),
    "execute_delta_sync": ("soclens.cli_commands.common", "execute_delta_sync"),
    "format_context": ("soclens.cli_commands.common", "format_context"),
    "is_auto_approved": ("soclens.cli_commands.common", "is_auto_approved"),
    "load_csv_entities": ("soclens.cli_commands.common", "load_csv_entities"),
    "_build_llm_client": ("soclens.cli_commands.llm_splunk", "_build_llm_client"),
    "_build_splunk_client_from_args": ("soclens.cli_commands.llm_splunk", "_build_splunk_client_from_args"),
    "_build_splunk_es_client_from_args": ("soclens.cli_commands.llm_splunk", "_build_splunk_es_client_from_args"),
    "_handle_bundle": ("soclens.cli_commands.llm_splunk", "_handle_bundle"),
    "_handle_llm": ("soclens.cli_commands.llm_splunk", "_handle_llm"),
    "_handle_splunk": ("soclens.cli_commands.llm_splunk", "_handle_splunk"),
    "_attach_ssl_flags_recursive": ("soclens.cli_commands.parser", "_attach_ssl_flags_recursive"),
    "build_parser": ("soclens.cli_commands.parser", "build_parser"),
    "_build_sigma_config_from_args": ("soclens.cli_commands.rf_research", "_build_sigma_config_from_args"),
    "_handle_research": ("soclens.cli_commands.rf_research", "_handle_research"),
    "_handle_rf": ("soclens.cli_commands.rf_research", "_handle_rf"),
    "_handle_sigma": ("soclens.cli_commands.rf_research", "_handle_sigma"),
    "_handle_watchlist": ("soclens.cli_commands.rf_research", "_handle_watchlist"),
    "_build_s1_client": ("soclens.cli_commands.sentinelone", "_build_s1_client"),
    "_handle_s1": ("soclens.cli_commands.sentinelone", "_handle_s1"),
    "_build_secret_store_config_from_args": ("soclens.cli_commands.settings_secrets_db", "_build_secret_store_config_from_args"),
    "_ensure_cli_settings_unlocked": ("soclens.cli_commands.settings_secrets_db", "_ensure_cli_settings_unlocked"),
    "_handle_db": ("soclens.cli_commands.settings_secrets_db", "_handle_db"),
    "_handle_mock_api": ("soclens.cli_commands.settings_secrets_db", "_handle_mock_api"),
    "_handle_secrets": ("soclens.cli_commands.settings_secrets_db", "_handle_secrets"),
    "_handle_settings": ("soclens.cli_commands.settings_secrets_db", "_handle_settings"),
    "_maybe_hydrate_startup_secrets": ("soclens.cli_commands.settings_secrets_db", "_maybe_hydrate_startup_secrets"),
    "RecordedFutureClient": ("soclens.connectors.recorded_future", "RecordedFutureClient"),
    "RecordedFutureError": ("soclens.connectors.recorded_future", "RecordedFutureError"),
    "ConfigurationError": ("soclens.core_config.config", "ConfigurationError"),
    "configure_logging": ("soclens.core_config.config", "configure_logging"),
    "ensure_utf8_console": ("soclens.core_config.config", "ensure_utf8_console"),
    "get_splunk_config": ("soclens.core_config.config", "get_splunk_config"),
    "suppress_insecure_ssl_warnings": ("soclens.core_config.config", "suppress_insecure_ssl_warnings"),
    "LocalLLMClient": ("soclens.llm_runtime", "LocalLLMClient"),
    "LocalLLMError": ("soclens.llm_runtime", "LocalLLMError"),
    "hydrate_secrets_from_store": ("soclens.core_config.config", "hydrate_secrets_from_store"),
    "build_secret_store_provider": ("soclens.secret_stores", "build_secret_store_provider"),
    "SyncLockError": ("soclens.logos.brand_sync", "SyncLockError"),
    "execute_domain_brand_sync": ("soclens.logos.brand_sync", "execute_domain_brand_sync"),
    "probe_api_capabilities": ("soclens.intel_engines.research", "probe_api_capabilities"),
    "research_target": ("soclens.intel_engines.research", "research_target"),
    "SecretStoreError": ("soclens.secret_stores", "SecretStoreError"),
    "SentinelOneError": ("soclens.connectors.sentinelone", "SentinelOneError"),
    "SigmaConfigurationError": ("soclens.intel_engines.sigma", "SigmaConfigurationError"),
    "load_rules": ("soclens.intel_engines.sigma", "load_rules"),
    "SplunkClient": ("soclens.connectors.splunk", "SplunkClient"),
    "SplunkValidator": ("soclens.connectors.splunk", "SplunkValidator"),
    "parse_savedsearches_files": ("soclens.connectors.splunk", "parse_savedsearches_files"),
    "SplunkESError": ("soclens.connectors.splunk_es", "SplunkESError"),
    "SplunkRFEnricher": ("soclens.connectors.splunk.rf_enrichment", "SplunkRFEnricher"),
}


def __getattr__(name: str) -> Any:
    spec = _LAZY_IMPORTS.get(name)
    if spec is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = spec
    import importlib

    mod = importlib.import_module(mod_name)
    val = getattr(mod, attr_name)
    globals()[name] = val
    return val


def _lazy(name: str) -> Any:
    if name in globals():
        return globals()[name]
    return __getattr__(name)

logger = logging.getLogger("soclens.cli")

def _write_validation_status(
    status_file: str | None,
    *,
    status: str,
    total: int,
    completed: int,
    successful: int,
    triggered: int,
    failed: int,
) -> None:
    if not status_file:
        return
    try:
        path = Path(status_file).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "pid": os.getpid(),
            "status": status,
            "timestamp": datetime.now(UTC).isoformat(),
            "total_searches": total,
            "completed": completed,
            "successful": successful,
            "triggered": triggered,
            "failed": failed,
            "progress_percent": round((completed / total) * 100, 2) if total > 0 else 0.0,
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    except Exception as exc:
        logger.warning("Failed to write status file '%s': %s", status_file, exc)


def _handle_validate(
    args: argparse.Namespace,
    processed_args: list[str],
    *,
    global_dry_run: bool,
    use_json: bool,
) -> int:
    raw_ca_bundle = getattr(args, "ca_bundle", None)
    clean_ca_bundle = (
        raw_ca_bundle.strip() if isinstance(raw_ca_bundle, str) and raw_ca_bundle.strip() else None
    )
    if bool(getattr(args, "insecure", False)) and bool(getattr(args, "verify_ssl", False)):
        if use_json:
            _lazy("_emit_cli_error")(
                ValueError("Cannot specify both --insecure and --verify-ssl."),
                use_json=True,
            )
        else:
            print("[-] Cannot specify both --insecure and --verify-ssl.", file=sys.stderr)
        return 1

    if args.background:
        child_args = [arg for arg in processed_args if arg != "--background"]
        log_file_path = Path(args.log_file or "validate_savedsearches.log").expanduser()
        log_file_path.parent.mkdir(parents=True, exist_ok=True)
        if "--log-file" not in child_args and not any(a.startswith("--log-file=") for a in child_args):
            child_args.extend(["--log-file", str(log_file_path)])

        if getattr(sys, "frozen", False):
            cmd = [sys.executable, *child_args]
        else:
            cmd = [sys.executable, "-m", "soclens.cli", *child_args]
        with log_file_path.open("a", encoding="utf-8") as log_handle:
            if os.name == "nt":
                creation_flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
                    subprocess, "CREATE_NEW_PROCESS_GROUP", 0
                )
                proc = subprocess.Popen(
                    cmd,
                    stdout=log_handle,
                    stderr=log_handle,
                    creationflags=creation_flags,
                    close_fds=True,
                )
            else:
                proc = subprocess.Popen(
                    cmd,
                    stdout=log_handle,
                    stderr=log_handle,
                    start_new_session=True,
                    close_fds=True,
                )

        if use_json:
            _lazy("_emit_json")({"pid": proc.pid, "log_file": str(log_file_path.resolve()), "status": "started"})
        else:
            print(f"[+] Spawned validation job in background (PID: {proc.pid}).")
            print(f"[+] Output logs will be written to: {log_file_path.resolve()}")
        return 0

    orig_stdout = sys.stdout
    orig_stderr = sys.stderr
    opened_log: io.TextIOWrapper | Any | None = None
    try:
        if args.log_file:
            log_path = Path(args.log_file).expanduser()
            log_path.parent.mkdir(parents=True, exist_ok=True)
            opened_log = log_path.open("a", encoding="utf-8")
            sys.stdout = opened_log
            sys.stderr = opened_log

        dry_run_val = bool(global_dry_run or getattr(args, "dry_run", False))
        if not use_json:
            print("=== Starting Splunk Saved Searches Validation ===")

        searches = _lazy("_run_quiet_if_json")(use_json, _lazy("parse_savedsearches_files"), args.input)
        if not searches:
            _write_validation_status(
                args.status_file,
                status="failed",
                total=0,
                completed=0,
                successful=0,
                triggered=0,
                failed=0,
            )
            print(f"[-] No saved searches found matching: {args.input}", file=sys.stderr)
            return 1

        if dry_run_val:
            if use_json:
                _lazy("_emit_json")({"dry_run": True, "total_searches": len(searches), "searches": searches})
                return 0
            print("--- DRY RUN MODE ACTIVE ---")
            for idx, search in enumerate(searches, 1):
                print(f"Search {idx}/{len(searches)}: [{search['stanza']}] in {search['file']}")
                print(f"  Query: {search['search']}")
            print("--- DRY RUN COMPLETED ---")
            return 0

        splunk_verify: bool | str | None
        if bool(getattr(args, "insecure", False)):
            splunk_verify = False
        elif clean_ca_bundle is not None:
            splunk_verify = clean_ca_bundle
        elif args.verify_ssl:
            splunk_verify = True
        else:
            splunk_verify = None

        resolved_cfg = _lazy("get_splunk_config")(
            host=args.host,
            token=args.token,
            username=args.username,
            password=args.password,
            app=args.app,
            verify_ssl=splunk_verify,
            required=True,
        )

        with _lazy("SplunkValidator")(
            host=resolved_cfg.host,
            token=resolved_cfg.token,
            username=resolved_cfg.username,
            password=resolved_cfg.password,
            app=resolved_cfg.app,
            verify_ssl=resolved_cfg.verify_ssl,
        ) as validator:
            if not use_json:
                print(f"Testing connectivity to Splunk Search Head: {validator.host}")
            if not validator.check_connection():
                _write_validation_status(
                    args.status_file,
                    status="failed",
                    total=len(searches),
                    completed=0,
                    successful=0,
                    triggered=0,
                    failed=len(searches),
                )
                print("[ERROR] Could not establish connection to Splunk REST API. Exiting.", file=sys.stderr)
                return 1

            total_searches = len(searches)
            completed_count = 0
            successful_count = 0
            triggered_count = 0
            failed_count = 0
            validation_results: list[dict[str, Any]] = []

            _write_validation_status(
                args.status_file,
                status="running",
                total=total_searches,
                completed=0,
                successful=0,
                triggered=0,
                failed=0,
            )

            if not use_json:
                print(f"Starting execution of {total_searches} searches with concurrency={args.concurrency}")
                print(f"Lookback window: {args.earliest} to {args.latest}")

            start_time = datetime.now(UTC)
            with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.concurrency)) as executor:
                futures_to_search = {
                    executor.submit(
                        validator.run_single_search,
                        s,
                        args.earliest,
                        args.latest,
                        args.timeout,
                    ): s
                    for s in searches
                }
                for future in concurrent.futures.as_completed(futures_to_search):
                    search_info = futures_to_search[future]
                    try:
                        res = future.result()
                    except Exception as exc:
                        res = {
                            "stanza": search_info["stanza"],
                            "query": search_info["search"],
                            "file": search_info["file"],
                            "status": "failed",
                            "trigger_count": 0,
                            "scan_count": 0,
                            "duration": 0.0,
                            "error_message": f"Thread exception: {exc}",
                            "sample_results": [],
                        }

                    completed_count += 1
                    if res["status"] == "success":
                        successful_count += 1
                        if res["trigger_count"] > 0:
                            triggered_count += 1
                    else:
                        failed_count += 1
                    validation_results.append(res)

                    if not use_json:
                        ind = "SUCCESS" if res["status"] == "success" else "FAILED"
                        trig = (
                            f" ({res['trigger_count']} triggers)"
                            if res["status"] == "success" and res["trigger_count"] > 0
                            else ""
                        )
                        print(f"Progress: [{completed_count}/{total_searches}] - {ind}{trig} - {res['stanza']}")
                        if res.get("error_message"):
                            print(f"  [!] Error: {res['error_message']}")

                    _write_validation_status(
                        args.status_file,
                        status="running",
                        total=total_searches,
                        completed=completed_count,
                        successful=successful_count,
                        triggered=triggered_count,
                        failed=failed_count,
                    )

            end_time = datetime.now(UTC)
            duration = (end_time - start_time).total_seconds()
            _write_validation_status(
                args.status_file,
                status="completed",
                total=total_searches,
                completed=completed_count,
                successful=successful_count,
                triggered=triggered_count,
                failed=failed_count,
            )

            report = {
                "summary": {
                    "total_searches": total_searches,
                    "completed": completed_count,
                    "successful": successful_count,
                    "triggered": triggered_count,
                    "failed": failed_count,
                    "start_time": start_time.isoformat(),
                    "end_time": end_time.isoformat(),
                    "duration_seconds": duration,
                },
                "results": validation_results,
            }

            out_path = Path(args.output).expanduser()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

            if use_json:
                _lazy("_emit_json")(report)
                return 0

            print(f"[SUCCESS] JSON validation report written to: {out_path.resolve()}")
            print("\n" + "=" * 50)
            print("V A L I D A T I O N   S U M M A R Y")
            print("=" * 50)
            print(f"Total Searches Executed: {total_searches}")
            print(f"Successful Execution:   {successful_count} ({(successful_count / total_searches) * 100:.1f}%)")
            print(f"Triggered Searches:     {triggered_count}")
            print(f"Failed Searches:        {failed_count} ({(failed_count / total_searches) * 100:.1f}%)")
            print(f"Total Execution Time:   {duration:.2f} seconds")
            print("=" * 50)
            return 0
    finally:
        sys.stdout = orig_stdout
        sys.stderr = orig_stderr
        if opened_log is not None:
            opened_log.close()


def main() -> None:
    """Primary CLI entrypoint for ``soclens`` and ``python -m soclens.cli``."""
    _lazy("ensure_utf8_console")()

    processed_args = _lazy("_preprocess_negative_args")(sys.argv[1:])
    parser = _lazy("build_parser")()
    args = parser.parse_args(processed_args)

    tz_arg = getattr(args, "timezone", None)
    if tz_arg:
        from soclens.platform.timezone import set_active_timezone

        try:
            set_active_timezone(tz_arg)
        except _lazy("ConfigurationError") as exc:
            print(f"[-] {exc}", file=sys.stderr)
            sys.exit(2)

    global_dry_run = bool(getattr(args, "dry_run", False))
    use_json = bool(getattr(args, "json", False))
    raw_ca_bundle = getattr(args, "ca_bundle", None)
    clean_ca_bundle = (
        raw_ca_bundle.strip() if isinstance(raw_ca_bundle, str) and raw_ca_bundle.strip() else None
    )
    use_insecure_ssl = bool(getattr(args, "insecure", False))
    if use_insecure_ssl and clean_ca_bundle is not None:
        _lazy("_emit_cli_error")(
            ValueError("Cannot specify both --insecure and --ca-bundle."),
            use_json=use_json,
        )
        sys.exit(1)

    prev_insecure_env = os.environ.get("SOCLENS_INSECURE_SSL")
    prev_ca_bundle_env = os.environ.get("RF_CA_BUNDLE")
    if use_insecure_ssl:
        os.environ["SOCLENS_INSECURE_SSL"] = "1"
        _lazy("suppress_insecure_ssl_warnings")()
    elif clean_ca_bundle is not None:
        os.environ["RF_CA_BUNDLE"] = clean_ca_bundle

    _lazy("configure_logging")(enable_console=True)

    try:
        _lazy("_ensure_cli_settings_unlocked")(args)

        if args.command in (
            "watchlist",
            "rf",
            "research",
            "sigma",
            "validate",
            "splunk",
            "s1",
            "llm",
            "web",
        ):
            _lazy("_maybe_hydrate_startup_secrets")(args)

        if args.command == "web":
            from soclens.core_config.config import get_database_config, get_workspace_dir
            from soclens.web import run_web_server

            explicit_admin = getattr(args, "admin", None)
            if explicit_admin is None:
                try:
                    ws_arg = getattr(args, "workspace", None)
                    ws_dir = Path(ws_arg).expanduser() if ws_arg else get_workspace_dir()
                    db_cfg = get_database_config(workspace_dir=ws_dir)
                    auto_admin = db_cfg.backend == "sqlite"
                except Exception:
                    auto_admin = False
            else:
                auto_admin = bool(explicit_admin)

            run_web_server(
                port=int(getattr(args, "port", 0)),
                open_browser=not bool(getattr(args, "no_browser", False)),
                admin=auto_admin,
                headless_backend=True if getattr(args, "headless_backend", False) else None,
                workspace_dir=getattr(args, "workspace", None),
                dry_run=bool(global_dry_run or getattr(args, "dry_run", False)),
            )
            rc = 0
        elif args.command == "watchlist":
            client = _lazy("_build_rf_client")(args)
            rc = _lazy("_handle_watchlist")(args, client, global_dry_run=global_dry_run, use_json=use_json)
        elif args.command == "rf":
            client = _lazy("_build_rf_client")(args)
            rc = _lazy("_handle_rf")(args, client, use_json=use_json)
        elif args.command == "research":
            needs_rf_client = not (
                getattr(args, "research_subcommand", None) == "osint"
                or bool(getattr(args, "osint_only", False))
            )
            res_client = _lazy("_build_rf_client")(args) if needs_rf_client else None
            rc = _lazy("_handle_research")(args, res_client, use_json=use_json)
        elif args.command == "sigma":
            client = _lazy("_build_rf_client")(args)
            rc = _lazy("_handle_sigma")(args, client, use_json=use_json)
        elif args.command == "validate":
            rc = _handle_validate(
                args,
                processed_args,
                global_dry_run=global_dry_run,
                use_json=use_json,
            )
        elif args.command == "splunk":
            rc = _lazy("_handle_splunk")(args, global_dry_run=global_dry_run, use_json=use_json)
        elif args.command == "bundle":
            rc = _lazy("_handle_bundle")(args, use_json=use_json)
        elif args.command == "s1":
            rc = _lazy("_handle_s1")(args, global_dry_run=global_dry_run, use_json=use_json)
        elif args.command == "llm":
            rc = _lazy("_handle_llm")(args, use_json=use_json)
        elif args.command == "settings":
            rc = _lazy("_handle_settings")(args, global_dry_run=global_dry_run, use_json=use_json)
        elif args.command == "secrets":
            rc = _lazy("_handle_secrets")(args, global_dry_run=global_dry_run, use_json=use_json)
        elif args.command == "db":
            rc = _lazy("_handle_db")(args, use_json=use_json)
        elif args.command == "mock-api":
            rc = _lazy("_handle_mock_api")(args, use_json=use_json)
        elif args.command == "doctor":
            from soclens.ops.doctor import format_doctor_report, run_doctor_checks

            report = run_doctor_checks(workspace_dir=getattr(args, "workspace", None))
            if use_json:
                print(json.dumps(report, indent=2))
            else:
                print(format_doctor_report(report))
            rc = 0 if report.get("ok") else 1
        else:
            parser.print_help()
            rc = 1

        if rc != 0:
            sys.exit(rc)
    except (
        _lazy("ConfigurationError"),
        _lazy("LocalLLMError"),
        _lazy("RecordedFutureError"),
        _lazy("SecretStoreError"),
        _lazy("SentinelOneError"),
        _lazy("SigmaConfigurationError"),
        _lazy("SplunkESError"),
        _lazy("SyncLockError"),
        FileNotFoundError,
        NotADirectoryError,
        ValueError,
        RuntimeError,
    ) as exc:
        _lazy("_emit_cli_error")(exc, use_json=use_json)
        sys.exit(1)
    finally:
        if use_insecure_ssl:
            if prev_insecure_env is None:
                os.environ.pop("SOCLENS_INSECURE_SSL", None)
            else:
                os.environ["SOCLENS_INSECURE_SSL"] = prev_insecure_env
        if clean_ca_bundle is not None:
            if prev_ca_bundle_env is None:
                os.environ.pop("RF_CA_BUNDLE", None)
            else:
                os.environ["RF_CA_BUNDLE"] = prev_ca_bundle_env


if __name__ == "__main__":
    main()


__all__ = [
    "LocalLLMClient",
    "RecordedFutureClient",
    "_attach_ssl_flags_recursive",
    "_build_llm_client",
    "_build_s1_client",
    "_build_secret_store_config_from_args",
    "_build_sigma_config_from_args",
    "_build_splunk_client_from_args",
    "_build_splunk_es_client_from_args",
    "build_parser",
    "clear_screen",
    "create_bundle",
    "execute_delta_sync",
    "execute_domain_brand_sync",
    "format_context",
    "is_auto_approved",
    "load_csv_entities",
    "main",
    "probe_api_capabilities",
    "research_target",
]
