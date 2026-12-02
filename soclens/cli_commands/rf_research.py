"""Recorded Future, Watchlist, Research, and Sigma CLI command handlers."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any

from soclens.cli_commands.common import (
    _RF_API_CATALOG,
    _collect_iocs_from_args,
    _emit_json,
    _mutation_succeeded,
    _resolve_write_dry_run,
    _run_quiet_if_json,
    _split_csv_arg,
    _stdin_is_tty,
    execute_delta_sync,
    format_context,
)
from soclens.connectors.osint import OSINTClient
from soclens.connectors.recorded_future import (
    ANALYST_NOTE_TOPICS,
    V2_EXTENSION_CATALOG,
)
from soclens.connectors.recorded_future.watchlist import (
    export_watchlist,
    filter_watchlist_entities,
    sort_watchlist_entities,
    validate_domains_live_status,
)
from soclens.core_config.config import (
    get_workspace_dir,
)
from soclens.intel_engines.research import (
    export_dossier_json,
    export_dossier_markdown,
    render_dossier_markdown,
)
from soclens.intel_engines.sigma import (
    SigmaConversionConfig,
    convert_sigma_rule,
    export_rules_to_splunk,
    interactive_loop,
    load_sigma_config,
    parse_field_list,
    parse_key_value_mapping,
    print_rule,
    search_rules,
)
from soclens.logos.brand_sync import (
    BRAND_SYNC_ISSUE_LABELS,
    analyze_brand_sync_issues,
    filter_brand_issues,
    get_domains_from_watchlist,
    load_brand_sync_state,
    resolve_state_path,
    run_continuous_brand_sync,
    sort_brand_issues,
    validate_domain_brand_sync,
)
from soclens.logos.extractor import load_domains_file

logger = logging.getLogger("soclens.cli")

def _cli_mod() -> Any:
    import soclens.cli as _c

    return _c

def _handle_watchlist(
    args: argparse.Namespace,
    client: Any,
    *,
    global_dry_run: bool,
    use_json: bool,
) -> int:
    sub = args.subcommand
    if not sub:
        print("Specify a watchlist subcommand (run 'soclens watchlist --help').", file=sys.stderr)
        return 1

    if sub == "list":
        watchlists = client.get_watchlists(
            list_types=args.type,
            name=args.name,
            limit=args.limit,
        )
        if args.watch_list_only:
            watchlists = [
                lst
                for lst in watchlists
                if str(lst.get("name", "")).strip().lower().endswith("watch list")
            ]
        if use_json:
            _emit_json(watchlists)
            return 0
        if not watchlists:
            print("No matching Recorded Future lists found.")
            return 0
        print(f"Successfully retrieved {len(watchlists)} list(s):\n")
        print(f"{'ID':<24} | {'Type':<14} | {'Name'}")
        print("-" * 72)
        for lst in watchlists:
            print(f"{str(lst.get('id', 'N/A')):<24} | {str(lst.get('type', 'N/A')):<14} | {lst.get('name', 'N/A')}")
        return 0

    if sub == "create":
        dry_run_val, auto_warn = _resolve_write_dry_run(args, global_dry_run)
        if dry_run_val:
            if auto_warn and not use_json:
                print("[!] Warning: SOCLENS_AUTO_APPROVE is not set. Running in DRY RUN mode.")
            payload = {"dry_run": True, "action": "create", "name": args.name, "type": args.type}
            if use_json:
                _emit_json(payload)
            else:
                print(f"[DRY-RUN] Would create list '{args.name}' (type={args.type})")
            return 0
        created = client.create_list(args.name, args.type)
        if use_json:
            _emit_json(created)
        else:
            print(f"[+] Created list '{created.get('name', args.name)}' (ID: {created.get('id')}, type: {created.get('type', args.type)})")
        return 0

    if sub == "info":
        info = client.get_list_info(args.list_id)
        if use_json:
            _emit_json(info)
        else:
            print(f"List ID: {info.get('id', args.list_id)}")
            for k, v in info.items():
                if k != "id":
                    print(f"  {k}: {v}")
        return 0

    if sub == "status":
        status = client.get_list_status(args.list_id)
        if use_json:
            _emit_json(status)
        else:
            print(f"List Status ({args.list_id}):")
            for k, v in status.items():
                print(f"  {k}: {v}")
        return 0

    if sub == "entities":
        entries = client.get_watchlist_entities(args.list_id)
        total_count = len(entries)
        filter_query = getattr(args, "filter_query", None)
        if filter_query:
            entries = filter_watchlist_entities(entries, str(filter_query))
        sort_by = str(getattr(args, "sort", "none") or "none")
        if sort_by != "none":
            entries = sort_watchlist_entities(
                entries,
                sort_by=sort_by,
                descending=bool(getattr(args, "descending", False)),
            )
        if use_json:
            _emit_json(entries)
            return 0
        if not entries:
            if total_count > 0 and filter_query:
                print(
                    f"No entities matched filter '{filter_query}' in watchlist '{args.list_id}' "
                    f"({total_count} total)."
                )
            else:
                print(f"Watchlist '{args.list_id}' is empty.")
            return 0
        count_note = (
            f"{len(entries)} of {total_count}"
            if filter_query and len(entries) != total_count
            else f"{len(entries)}"
        )
        print(f"Successfully retrieved {count_note} entity/entities from '{args.list_id}':\n")
        print(f"{'Entity ID':<24} | {'Type':<18} | {'Status':<10} | {'Name':<25} | {'Context'}")
        print("-" * 96)
        for entry in entries:
            entity = entry.get("entity", {}) or {}
            status = entry.get("status", "N/A")
            context_str = format_context(entry.get("context"))
            print(
                f"{str(entity.get('id', 'N/A')):<24} | {str(entity.get('type', 'N/A')):<18} | "
                f"{str(status):<10} | {str(entity.get('name', 'N/A')):<25} | {context_str}"
            )
        return 0

    if sub == "text-entries":
        items = client.get_text_entries(args.list_id)
        if use_json:
            _emit_json(items)
        else:
            for item in items:
                print(item)
        return 0

    if sub == "tags":
        tagged = client.get_entities_with_tags(args.list_id)
        if use_json:
            _emit_json(tagged)
        else:
            for row in tagged:
                ent = row.get("entity", {}) or {}
                tags = [str(t.get("name", t)) if isinstance(t, dict) else str(t) for t in (row.get("tags") or [])]
                print(f"{ent.get('id', 'N/A')} ({ent.get('name', 'N/A')}): {', '.join(tags) or 'none'}")
        return 0

    if sub == "replace-tags":
        tags_list = _split_csv_arg(args.tags)
        dry_run_val, auto_warn = _resolve_write_dry_run(args, global_dry_run)
        if dry_run_val:
            if auto_warn and not use_json:
                print("[!] Warning: SOCLENS_AUTO_APPROVE is not set. Running in DRY RUN mode.")
            payload = {"dry_run": True, "list_id": args.list_id, "entity": args.entity, "tags": tags_list}
            if use_json:
                _emit_json(payload)
            else:
                print(f"[DRY-RUN] Would replace tags on '{args.entity}' in '{args.list_id}': {tags_list}")
            return 0
        res = client.replace_entity_tags(args.list_id, args.entity, tags_list, entity_type=args.entity_type)
        if use_json:
            _emit_json(res)
        else:
            print(f"[+] Updated tags on '{args.entity}' in '{args.list_id}'.")
        return 0

    if sub == "add":
        dry_run_val, auto_warn = _resolve_write_dry_run(args, global_dry_run)
        if dry_run_val:
            if auto_warn and not use_json:
                print("[!] Warning: SOCLENS_AUTO_APPROVE is not set. Running in DRY RUN mode: Would have added entity.")
            if use_json:
                _emit_json(
                    {
                        "dry_run": True,
                        "action": "add",
                        "list_id": args.list_id,
                        "entity_type": args.entity_type,
                        "name": args.name,
                    }
                )
            else:
                print(
                    f"[DRY-RUN] Would have added entity '{args.name}' of type "
                    f"'{args.entity_type}' to watchlist '{args.list_id}'"
                )
            return 0

        add_kwargs: dict[str, Any] = {}
        if args.annotation is not None:
            add_kwargs["context"] = {"annotation": args.annotation}
        if args.resolve:
            add_kwargs["resolve"] = True
        if args.is_id:
            add_kwargs["is_id"] = True

        res = client.add_entity(args.list_id, args.entity_type, args.name, **add_kwargs)
        if not _mutation_succeeded(res):
            print(f"[-] Failed to add entity to watchlist '{args.list_id}'", file=sys.stderr)
            return 1
        if use_json:
            _emit_json({"list_id": args.list_id, "entity_type": args.entity_type, "name": args.name, "response": res})
        else:
            print(f"[+] Successfully added entity '{args.name}' to watchlist '{args.list_id}'")
        return 0

    if sub == "remove":
        dry_run_val, auto_warn = _resolve_write_dry_run(args, global_dry_run)
        target_desc = f"{args.entity_id}:{args.entity_value}" if args.entity_value else args.entity_id
        if dry_run_val:
            if auto_warn and not use_json:
                print("[!] Warning: SOCLENS_AUTO_APPROVE is not set. Running in DRY RUN mode: Would have removed entity.")
            if use_json:
                _emit_json({"dry_run": True, "action": "remove", "list_id": args.list_id, "target": target_desc})
            else:
                print(f"[DRY-RUN] Would have removed entity '{target_desc}' from watchlist '{args.list_id}'")
            return 0

        rem_kwargs: dict[str, Any] = {}
        if getattr(args, "is_id", False):
            rem_kwargs["is_id"] = True
        if getattr(args, "no_resolve", False):
            rem_kwargs["resolve"] = False

        if args.entity_value is not None:
            res = client.remove_entity(
                args.list_id,
                args.entity_value,
                entity_type=args.entity_id,
                **rem_kwargs,
            )
        else:
            res = client.remove_entity(args.list_id, args.entity_id, **rem_kwargs)
        if not _mutation_succeeded(res):
            print(f"[-] Failed to remove entity from watchlist '{args.list_id}'", file=sys.stderr)
            return 1
        if use_json:
            _emit_json({"list_id": args.list_id, "target": target_desc, "response": res})
        elif isinstance(res, dict) and str(res.get("result", "")).strip().lower() == "unchanged":
            print(
                f"[*] Entity '{target_desc}' was not present in watchlist '{args.list_id}' (unchanged)"
            )
        else:
            print(f"[+] Successfully removed entity '{target_desc}' from watchlist '{args.list_id}'")
        return 0

    if sub == "sync":
        dry_run_val, auto_warn = _resolve_write_dry_run(args, global_dry_run)
        if auto_warn and not use_json:
            print("[!] Warning: SOCLENS_AUTO_APPROVE is not set. Bypassing write operations and running in DRY RUN mode.")
        ok = _run_quiet_if_json(
            use_json,
            execute_delta_sync,
            client,
            args.list_id,
            args.csv_path,
            args.type,
            dry_run=dry_run_val,
            interactive=False,
            force_remove=args.force_remove,
        )
        if not ok:
            return 1
        if use_json:
            _emit_json({"status": "ok", "list_id": args.list_id, "csv_path": args.csv_path, "dry_run": dry_run_val})
        return 0

    if sub == "export":
        dest_path = args.output_flag or args.output_path
        if not dest_path:
            print("[-] Output path is required for watchlist export.", file=sys.stderr)
            return 1
        ok = _run_quiet_if_json(
            use_json,
            export_watchlist,
            client,
            args.list_id,
            dest_path,
            file_format=args.format,
        )
        if not ok:
            return 1
        if use_json:
            _emit_json({"status": "ok", "list_id": args.list_id, "output_path": str(dest_path), "format": args.format})
        return 0

    if sub == "validate-liveness":
        dry_run_val, _ = _resolve_write_dry_run(args, global_dry_run)
        ok = _run_quiet_if_json(
            use_json,
            validate_domains_live_status,
            client,
            args.list_id,
            interactive=args.interactive,
            dry_run=dry_run_val,
        )
        if not ok:
            return 1
        if use_json:
            _emit_json({"status": "ok", "list_id": args.list_id, "dry_run": dry_run_val})
        return 0

    if sub in ("sync-logos", "validate-logos"):
        if sub == "sync-logos":
            if args.interval < 0:
                print("[-] --interval must be >= 0.", file=sys.stderr)
                return 1
            if args.max_runs is not None and args.max_runs < 1:
                print("[-] --max-runs must be >= 1.", file=sys.stderr)
                return 1
            if args.grace_failures < 1:
                print("[-] --grace-failures must be >= 1.", file=sys.stderr)
                return 1

        if args.domains_file:
            df_path = Path(args.domains_file).expanduser()
            if not df_path.is_file():
                print(f"[-] Domains file not found: {df_path}", file=sys.stderr)
                return 1

        domains: list[str] = []
        if args.source_list_id:
            domains = get_domains_from_watchlist(client, args.source_list_id)
        elif args.domains_file:
            domains = load_domains_file(args.domains_file)
        elif args.domains:
            domains = [d.strip() for d in args.domains.split(",") if d.strip()]

        if not domains:
            print("[-] No valid domains found from --domains, --domains-file, or --source-list-id.", file=sys.stderr)
            return 1

        extra_hashes = [h.strip() for h in args.ignore_hashes.split(",") if h.strip()] if args.ignore_hashes else None
        ignore_hashes_file = args.ignore_hashes_file
        raw_out_locs = args.output_locations
        output_locations_file = (
            raw_out_locs.strip() if isinstance(raw_out_locs, str) and raw_out_locs.strip() else None
        )

        if sub == "sync-logos":
            dry_run_val, auto_warn = _resolve_write_dry_run(args, global_dry_run)
            if auto_warn and not use_json:
                print("[!] Warning: SOCLENS_AUTO_APPROVE is not set. Bypassing write operations and running in DRY RUN mode.")

            if args.watch:
                summary = _run_quiet_if_json(
                    use_json,
                    run_continuous_brand_sync,
                    client,
                    args.list_id,
                    domains=domains if not args.source_list_id and not args.domains_file else None,
                    source_list_id=args.source_list_id,
                    domains_file=args.domains_file,
                    dry_run=dry_run_val,
                    output_locations_file=output_locations_file,
                    ignore_hashes_file=ignore_hashes_file,
                    extra_hashes=extra_hashes,
                    interval_seconds=args.interval,
                    max_runs=args.max_runs,
                    state_file=args.state_file,
                    lock_file=args.lock_file,
                    state_grace_failures=args.grace_failures,
                    workspace_dir=get_workspace_dir(),
                )
                if use_json:
                    _emit_json(summary)
                else:
                    print(
                        f"[*] Continuous brand sync finished: attempted={summary['runs_attempted']}, "
                        f"succeeded={summary['runs_succeeded']}, failed={summary['runs_failed']}"
                    )
                return 0 if summary.get("runs_failed", 0) == 0 else 1

            sync_kwargs: dict[str, Any] = {
                "dry_run": dry_run_val,
                "output_locations_file": output_locations_file,
                "ignore_hashes_file": ignore_hashes_file,
                "extra_hashes": extra_hashes,
            }
            if args.state_file is not None:
                sync_kwargs["state_file"] = args.state_file
            if args.grace_failures != 3:
                sync_kwargs["state_grace_failures"] = args.grace_failures

            ok = _run_quiet_if_json(
                use_json,
                _cli_mod().execute_domain_brand_sync,
                client,
                args.list_id,
                domains,
                **sync_kwargs,
            )
            if not ok:
                return 1
            if use_json:
                _emit_json(
                    {
                        "status": "ok",
                        "list_id": args.list_id,
                        "domains": domains,
                        "dry_run": dry_run_val,
                        "output_locations": output_locations_file,
                    }
                )
            return 0

        ok = _run_quiet_if_json(
            use_json,
            validate_domain_brand_sync,
            client,
            args.list_id,
            domains,
            output_locations_file=output_locations_file,
            ignore_hashes_file=ignore_hashes_file,
            extra_hashes=extra_hashes,
        )
        if not ok:
            return 1
        if use_json:
            _emit_json(
                {
                    "status": "ok",
                    "list_id": args.list_id,
                    "domains": domains,
                    "dry_run": True,
                    "output_locations": output_locations_file,
                }
            )
        return 0

    if sub == "brand-issues":
        if args.grace_failures < 1:
            print("[-] --grace-failures must be >= 1.", file=sys.stderr)
            return 1
        ws_dir = get_workspace_dir()
        state_path = resolve_state_path(args.state_file, ws_dir)
        state = load_brand_sync_state(state_path)
        wl_domains = (
            _run_quiet_if_json(use_json, get_domains_from_watchlist, client, args.source_list_id)
            if args.source_list_id
            else None
        )
        existing_entries = (
            client.get_watchlist_entities(args.list_id) if args.list_id else None
        )
        report = analyze_brand_sync_issues(
            state=state,
            watchlist_domains=wl_domains,
            existing_entries=existing_entries,
            grace_failures=args.grace_failures,
        )
        filtered = filter_brand_issues(
            report.issues,
            category=args.category,
            query=args.filter_query or "",
        )
        ordered = sort_brand_issues(
            filtered,
            sort_by=args.sort,
            descending=bool(args.desc),
        )
        if use_json:
            _emit_json(
                {
                    "state_file": str(state_path),
                    "category": args.category,
                    "sort": args.sort,
                    "descending": bool(args.desc),
                    "filter": args.filter_query,
                    "filtered_count": len(ordered),
                    "report": report.to_dict(),
                    "issues": [issue.to_dict() for issue in ordered],
                }
            )
            return 0

        cat_label = BRAND_SYNC_ISSUE_LABELS.get(args.category, args.category)
        print(
            f"[*] Brand Sync Health ({state_path}): total={report.total_domains} | "
            f"healthy={report.healthy_domains} | missing_hashes={report.missing_hashes_count} "
            f"(silent={report.silent_zero_hashes_count}, domain_err={report.domain_errors_count}) | "
            f"img_err={report.image_errors_count} | grace_risk={report.failing_grace_count} | "
            f"shared_hashes={report.duplicate_hashes_count}"
        )
        print(
            f"[*] Dashboard '{cat_label}' ({len(ordered)} issue(s), sort={args.sort}, "
            f"order={'desc' if args.desc else 'asc'}):"
        )
        if not ordered:
            print("    (no matching issues)")
            return 0
        print(f"    {'DOMAIN / KEY':<34} {'STATUS':<22} {'HASHES':>6} {'FAILS':>5}  DETAIL")
        print(f"    {'-' * 34} {'-' * 22} {'-' * 6} {'-' * 5}  {'-' * 40}")
        for issue in ordered:
            print(
                f"    {issue.domain:<34} {issue.status:<22} "
                f"{issue.hash_count:>6} {issue.consecutive_failures:>5}  {issue.reason}"
            )
        return 0

    print(f"[-] Unknown watchlist subcommand: {sub}", file=sys.stderr)
    return 1


def _handle_rf(args: argparse.Namespace, client: Any, *, use_json: bool) -> int:
    sub = args.rf_subcommand
    if not sub:
        print("Specify an `rf` subcommand (run `soclens rf --help` for options).", file=sys.stderr)
        return 1

    if sub == "apis":
        if use_json:
            _emit_json(list(_RF_API_CATALOG))
            return 0
        print(f"{'API Family':<32} | {'Auth':<20} | {'Base Path'}")
        print("-" * 88)
        for item in _RF_API_CATALOG:
            print(f"{item['family']:<32} | {item['auth']:<20} | {item['base_path']}")
        return 0

    if sub in ("entity-match", "match"):
        types = _split_csv_arg(args.types) or None
        matches = client.entity_match(args.name, types=types, limit=args.limit)
        if use_json:
            _emit_json(matches)
            return 0
        if not matches:
            print(f"No entities matched '{args.name}'.")
            return 0
        for m in matches:
            print(f"{m.get('id', 'N/A'):<28} | {m.get('type', 'N/A'):<16} | {m.get('name', 'N/A')}")
        return 0

    if sub == "entity-lookup":
        data = client.entity_lookup(args.entity_id)
        _emit_json(data)
        return 0

    if sub == "lookup":
        fields = _split_csv_arg(args.fields) or None
        data = client.v2_lookup(args.entity_type, args.entity_id, fields=fields, metadata=args.metadata)
        if use_json:
            _emit_json(data)
        else:
            ent = (data.get("data") or {}).get("entity") or {}
            risk = (data.get("data") or {}).get("risk") or {}
            print(
                f"Entity: {ent.get('name', args.entity_id)} ({ent.get('id', 'N/A')}) | "
                f"Risk Score: {risk.get('score', 'N/A')} ({risk.get('riskString', 'N/A')})"
            )
            if not risk and data:
                _emit_json(data)
        return 0

    if sub == "company":
        fields = _split_csv_arg(args.fields) or None
        data = client.v2_company_by_domain(args.domain, fields=fields)
        _emit_json(data)
        return 0

    if sub == "search":
        params: dict[str, Any] = {"limit": args.limit}
        if args.freetext:
            params["freetext"] = args.freetext
        if args.risk_score:
            params["riskScore"] = args.risk_score
        if args.fields:
            params["fields"] = _split_csv_arg(args.fields)
        data = client.v2_search(args.entity_type, **params)
        _emit_json(data)
        return 0

    if sub == "risklist":
        if args.stat:
            headers = client.v2_stat_risklist(args.entity_type, fmt=args.format, list_name=args.list_name)
            _emit_json(headers)
            return 0
        content = client.v2_risklist(args.entity_type, fmt=args.format, list_name=args.list_name)
        if args.output:
            out_path = Path(args.output).expanduser()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                out_path.write_bytes(content)
            elif isinstance(content, dict):
                out_path.write_text(json.dumps(content, indent=2), encoding="utf-8")
            else:
                out_path.write_text(str(content), encoding="utf-8")
            if use_json:
                _emit_json({"output_path": str(out_path), "entity_type": args.entity_type})
            else:
                print(f"[+] Risk list written to {out_path}")
            return 0
        if isinstance(content, dict):
            _emit_json(content)
        elif isinstance(content, bytes):
            sys.stdout.buffer.write(content)
        else:
            print(content)
        return 0

    if sub == "riskrules":
        data = client.v2_riskrules(args.entity_type)
        _emit_json(data)
        return 0

    if sub == "enrich":
        iocs = _collect_iocs_from_args(args)
        data = client.soar_enrich(iocs, metadata=args.metadata)
        if use_json:
            _emit_json(data)
        else:
            results = (data.get("data") or {}).get("results") or []
            if not results:
                _emit_json(data)
            else:
                for item in results:
                    ent = item.get("entity") or {}
                    risk = item.get("risk") or {}
                    print(f"{ent.get('name', ent.get('id', 'N/A')):<32} | Score: {risk.get('score', 'N/A')}")
        return 0

    if sub == "triage":
        iocs = _collect_iocs_from_args(args)
        data = client.soar_triage(args.context, iocs, threshold=args.threshold)
        _emit_json(data)
        return 0

    if sub == "contexts":
        data = client.soar_get_contexts()
        _emit_json(data)
        return 0

    if sub == "alerts":
        if args.alert_id:
            data = client.get_alert_v3(args.alert_id)
        else:
            data = client.search_alerts_v3(
                triggered=args.triggered,
                status_in_portal=args.status,
                alert_rule=args.rule,
                freetext=args.freetext,
                limit=args.limit,
                offset=args.offset,
            )
        _emit_json(data)
        return 0

    if sub == "playbook-alerts":
        if args.alert_id:
            data = client.get_playbook_alert(args.category, args.alert_id)
        else:
            cats = _split_csv_arg(args.categories) or None
            statuses = _split_csv_arg(args.statuses) or None
            data = client.search_playbook_alerts(categories=cats, statuses=statuses, limit=args.limit)
        _emit_json(data)
        return 0

    if sub == "cases":
        if args.case_id:
            data = client.lookup_cases([args.case_id])
        else:
            statuses = _split_csv_arg(args.statuses) or None
            priorities = _split_csv_arg(args.priorities) or None
            data = client.search_cases(statuses=statuses, priorities=priorities, limit=args.limit)
        _emit_json(data)
        return 0

    if sub == "sandbox":
        if args.sample_id:
            data = (
                client.sandbox_get_overview(args.sample_id)
                if args.overview
                else client.sandbox_get_sample(args.sample_id)
            )
        elif args.query:
            data = client.sandbox_search(args.query, limit=args.limit)
        else:
            print("[-] Provide --query or --sample-id for `rf sandbox`.", file=sys.stderr)
            return 1
        _emit_json(data)
        return 0

    if sub == "fields":
        data = client.v2_fields(args.entity_type)
        _emit_json(data)
        return 0

    if sub == "extension":
        if args.list or not (args.entity_type and args.entity_id and args.extension):
            if use_json:
                _emit_json(V2_EXTENSION_CATALOG)
            else:
                for etype, ext_names in V2_EXTENSION_CATALOG.items():
                    print(f"{etype:<14}: {', '.join(ext_names)}")
            return 0 if args.list else 1
        data = client.v2_lookup_extension(
            args.entity_type,
            args.entity_id,
            args.extension,
            metadata=args.metadata,
        )
        _emit_json(data)
        return 0

    print(f"[-] Unknown rf subcommand: {sub}", file=sys.stderr)
    return 1


def _write_binary_output(data: bytes, output_path: str | None, *, default_label: str) -> None:
    if output_path:
        dest = Path(output_path).expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        print(f"[+] Wrote {len(data)} bytes ({default_label}) to {dest}")
        return
    try:
        print(data.decode("utf-8"))
    except UnicodeDecodeError:
        print(f"[*] Received {len(data)} binary bytes ({default_label}); pass -o/--output to save.")


def _handle_research(
    args: argparse.Namespace,
    client: Any,
    *,
    use_json: bool,
) -> int:
    sub = args.research_subcommand
    if not sub:
        print("Specify a `research` subcommand (run `soclens research --help` for options).", file=sys.stderr)
        return 1

    if sub == "osint":
        if getattr(args, "list_sources", False):
            rows = OSINTClient().source_availability()
            if use_json:
                _emit_json(rows)
                return 0
            print(f"{'Source':<44} | {'Tier':<17} | {'Status':<16} | {'Note'}")
            print("-" * 116)
            for row in rows:
                print(
                    f"{str(row['title']):<44} | {str(row['tier']):<17} | "
                    f"{str(row['state']):<16} | {row['note']}"
                )
            return 0
        if not args.target:
            print("[-] Provide a target or pass `--list-sources` for `research osint`.", file=sys.stderr)
            return 1
        osint_srcs = _split_csv_arg(args.sources) or None
        dossier = _cli_mod().research_target(
            None,
            args.target,
            explicit_type=args.type,
            include_rf=False,
            include_osint=True,
            osint_sources=osint_srcs,
        )
        if args.output:
            fmt = args.format or ("json" if str(args.output).lower().endswith(".json") else "markdown")
            written = (
                export_dossier_json(dossier, args.output)
                if fmt == "json"
                else export_dossier_markdown(dossier, args.output)
            )
            if not use_json:
                print(f"[+] OSINT dossier written to {written}")
        if use_json:
            _emit_json(dossier.to_dict())
        else:
            print(render_dossier_markdown(dossier))
        return 0

    if sub in ("investigate", "dossier"):
        mods = _split_csv_arg(args.modules) or None
        exts = _split_csv_arg(args.extensions) or None
        osint_srcs = _split_csv_arg(getattr(args, "osint_sources", None)) or None
        osint_only = bool(getattr(args, "osint_only", False))
        no_osint = bool(getattr(args, "no_osint", False))
        kwargs: dict[str, Any] = {
            "explicit_type": args.type,
            "modules": mods,
            "deep": bool(args.deep),
            "extensions": exts,
            "links_scope": args.links_scope,
            "links_timeframe": args.links_timeframe,
            "limit": args.limit,
        }
        if osint_only:
            kwargs["include_rf"] = False
            kwargs["include_osint"] = True
        elif no_osint:
            kwargs["include_osint"] = False
        if osint_srcs is not None:
            kwargs["osint_sources"] = osint_srcs
        dossier = _cli_mod().research_target(
            None if osint_only else client,
            args.target,
            **kwargs,
        )
        if args.output:
            fmt = args.format or ("json" if str(args.output).lower().endswith(".json") else "markdown")
            written = (
                export_dossier_json(dossier, args.output)
                if fmt == "json"
                else export_dossier_markdown(dossier, args.output)
            )
            if not use_json:
                print(f"[+] Dossier written to {written}")
        if use_json:
            _emit_json(dossier.to_dict())
        else:
            print(render_dossier_markdown(dossier))
        return 0

    if client is None:
        client = _cli_mod().RecordedFutureClient()

    if sub == "capabilities":
        rows = _cli_mod().probe_api_capabilities(client)
        if use_json:
            _emit_json(rows)
            return 0
        print(f"{'API Family':<34} | {'Status':<14} | {'HTTP':<4} | {'ms':>7} | {'Detail'}")
        print("-" * 100)
        for row in rows:
            code = str(row.get("status_code") or "-")
            print(
                f"{str(row.get('family', '')):<34} | {str(row.get('status', '')):<14} | "
                f"{code:<4} | {float(row.get('elapsed_ms', 0.0)):>7.1f} | {row.get('detail', '')}"
            )
        return 0

    if sub == "links":
        if args.metadata == "entities":
            _emit_json(client.links_metadata_entities())
            return 0
        if args.metadata == "events":
            _emit_json(client.links_metadata_events())
            return 0
        if args.metadata == "sections":
            _emit_json(client.links_metadata_sections())
            return 0
        if not args.entities:
            print("[-] Provide at least one entity ID or use --metadata for `research links`.", file=sys.stderr)
            return 1
        data = client.links_search(
            list(args.entities),
            sections=_split_csv_arg(args.sections) or None,
            entity_types=_split_csv_arg(args.types) or None,
            sources=_split_csv_arg(args.sources) or None,
            timeframe=args.timeframe,
            connected_entities=_split_csv_arg(args.connected) or None,
            search_scope=args.scope,
            per_entity_type=args.per_type,
        )
        _emit_json(data)
        return 0

    if sub == "notes":
        if args.topics:
            if use_json:
                _emit_json(ANALYST_NOTE_TOPICS)
            else:
                for topic_name, topic_id in sorted(ANALYST_NOTE_TOPICS.items()):
                    print(f"{topic_id:<10} | {topic_name}")
            return 0
        if args.note_id and args.export:
            blob = client.export_analyst_note(args.note_id, fmt=args.export)
            if use_json:
                _emit_json({"note_id": args.note_id, "format": args.export, "bytes": len(blob)})
            else:
                _write_binary_output(blob, args.output, default_label=f"note {args.export}")
            return 0
        if args.note_id and args.attachment:
            blob = client.get_analyst_note_attachment(args.note_id)
            if use_json:
                _emit_json({"note_id": args.note_id, "bytes": len(blob)})
            else:
                _write_binary_output(blob, args.output, default_label="note attachment")
            return 0
        if args.note_id:
            data = client.lookup_analyst_note(args.note_id, serialization=args.serialization)
            _emit_json(data)
            return 0
        data = client.search_analyst_notes(
            entity=args.entity,
            topic=args.topic,
            title=args.title,
            label=args.label,
            source=args.source,
            published=args.published,
            serialization=args.serialization,
            enterprise_only=bool(args.enterprise_only),
            limit=args.limit,
        )
        _emit_json(data)
        return 0

    if sub == "actors":
        if args.threat_maps:
            _emit_json(client.get_threat_maps())
            return 0
        if args.categories:
            _emit_json(client.get_threat_actor_categories())
            return 0
        if args.map:
            _emit_json(client.get_threat_actor_map(org_id=args.org_id))
            return 0
        _emit_json(client.search_threat_actors(name=args.query, limit=args.limit))
        return 0

    if sub == "malware":
        if args.categories:
            _emit_json(client.get_malware_categories())
            return 0
        if args.map:
            _emit_json(client.get_malware_threat_map(org_id=args.org_id))
            return 0
        if args.v2_search:
            _emit_json(client.v2_search("malware", freetext=args.v2_search, limit=args.limit))
            return 0
        if args.v2_lookup:
            _emit_json(client.v2_lookup("malware", args.v2_lookup))
            return 0
        if args.reports_sha256:
            q_val = args.query or f"static.sha256 == '{args.reports_sha256}'"
            _emit_json(
                client.malware_intel_sandbox_reports(
                    args.reports_sha256,
                    q_val,
                    start_date=args.start_date,
                    end_date=args.end_date,
                    limit=args.limit,
                )
            )
            return 0
        if args.iocs:
            iocs = _collect_iocs_from_args(args)
            _emit_json(
                client.malware_intel_query_iocs(
                    sha256_list=iocs.get("hash"),
                    ip_list=iocs.get("ip"),
                    domain_list=iocs.get("domain"),
                    url_list=iocs.get("url"),
                    field=args.field,
                    operator=args.operator,
                    start_date=args.start_date,
                    end_date=args.end_date,
                )
            )
            return 0
        if args.query:
            fn = client.malware_intel_query_nl if args.nl else client.malware_intel_query
            _emit_json(
                fn(
                    args.query,
                    field=args.field,
                    start_date=args.start_date,
                    end_date=args.end_date,
                )
            )
            return 0
        print("[-] Specify a query or flag for `research malware` (see --help).", file=sys.stderr)
        return 1

    if sub == "risk":
        if args.company and args.rule:
            _emit_json(
                client.get_active_company_risk_rule(
                    args.company, args.rule, limit=args.limit
                )
            )
            return 0
        if args.history:
            _emit_json(
                client.search_risk_history(
                    list(args.history),
                    start_date=args.from_date,
                    end_date=args.to_date,
                )
            )
            return 0
        print("[-] Provide --history <entities...> or --company + --rule for `research risk`.", file=sys.stderr)
        return 1

    if sub == "identity":
        if args.detections:
            _emit_json(
                client.identity_detections(
                    domains=_split_csv_arg(args.domains) or None,
                    novel_only=True if args.novel_only else None,
                    malware_only=True if args.malware_only else None,
                    limit=args.limit,
                )
            )
            return 0
        if args.domains:
            _emit_json(client.identity_search(domains=_split_csv_arg(args.domains), limit=args.limit))
            return 0
        if args.subjects:
            _emit_json(client.identity_lookup(subjects=_split_csv_arg(args.subjects), limit=args.limit))
            return 0
        if args.hostname:
            _emit_json(client.identity_hostname_lookup(args.hostname, limit=args.limit))
            return 0
        if args.ip:
            _emit_json(client.identity_ip_lookup(ip=args.ip, limit=args.limit))
            return 0
        if args.password_hash:
            key = "prefix" if len(args.password_hash.strip()) == 5 else "hash"
            _emit_json(
                client.identity_password_lookup(
                    [{"algorithm": args.algorithm, key: args.password_hash.strip()}]
                )
            )
            return 0
        if args.incident_source:
            _emit_json(client.identity_incident_report(args.incident_source, limit=args.limit))
            return 0
        if args.dump is not None:
            _emit_json(client.identity_dump_metadata(names=_split_csv_arg(args.dump), limit=args.limit))
            return 0
        print("[-] Provide an Identity Intelligence query option (see --help).", file=sys.stderr)
        return 1

    if sub == "extension":
        if args.list or not (args.entity_type and args.entity_id and args.extension):
            if use_json:
                _emit_json(V2_EXTENSION_CATALOG)
            else:
                for etype, ext_names in V2_EXTENSION_CATALOG.items():
                    print(f"{etype:<14}: {', '.join(ext_names)}")
            return 0 if args.list else 1
        _emit_json(
            client.v2_lookup_extension(
                args.entity_type,
                args.entity_id,
                args.extension,
                metadata=args.metadata,
            )
        )
        return 0

    if sub == "rules":
        if args.entities_list:
            _emit_json(client.get_detection_rule_entities())
            return 0
        if args.entity_types:
            _emit_json(client.get_detection_rule_entity_types())
            return 0
        if args.alert_rules is not None:
            _emit_json(
                client.search_alert_rules(
                    freetext=args.alert_rules or None,
                    limit=args.limit,
                )
            )
            return 0
        rtypes = _split_csv_arg(args.types) or ["sigma", "yara", "snort"]
        entities = _split_csv_arg(args.entity) or None
        _emit_json(
            client.search_detection_rules(
                days=args.days,
                rule_types=rtypes,
                entities=entities,
                title=args.title,
                limit=args.limit,
            )
        )
        return 0

    if sub == "collective-insights":
        if args.exclusions_org:
            _emit_json(
                client.list_collective_insights_exclusions(
                    args.exclusions_org, limit=args.limit
                )
            )
            return 0
        filt: dict[str, Any] = {}
        assoc: dict[str, Any] = {}
        if args.malware:
            assoc["malware"] = {"name": args.malware}
        if args.actor:
            assoc["threat_actor"] = {"name": args.actor}
        if args.mitre:
            assoc["mitre_code"] = {"name": args.mitre}
        if assoc:
            filt["associated_threats"] = assoc
        if args.indicator_type:
            filt["indicator_type"] = args.indicator_type
        if args.from_date or args.to_date:
            det_time: dict[str, str] = {}
            if args.from_date:
                det_time["from"] = args.from_date
            if args.to_date:
                det_time["to"] = args.to_date
            filt["detection_time"] = det_time
        _emit_json(
            client.search_collective_insights(
                filters=filt or None, limit=args.limit
            )
        )
        return 0

    if sub == "fusion":
        if args.stat:
            _emit_json(client.fusion_stat_file(args.stat))
            return 0
        if args.get:
            blob = client.fusion_get_file(args.get)
            if use_json:
                _emit_json({"path": args.get, "bytes": len(blob)})
            else:
                _write_binary_output(blob, args.output, default_label=f"fusion {args.get}")
            return 0
        ls_path = args.ls or "/public"
        _emit_json(client.fusion_list_directory(ls_path))
        return 0

    if sub == "taxii2":
        if args.objects:
            _emit_json(
                client.taxii2_get_objects(
                    args.objects,
                    api_root=args.root,
                    limit=args.limit,
                    added_after=args.added_after,
                )
            )
            return 0
        if args.collections:
            _emit_json(client.taxii2_get_collections(api_root=args.root))
            return 0
        _emit_json(client.taxii2_discover())
        return 0

    if sub == "ato":
        if args.sources:
            _emit_json(client.ato_list_sources())
            return 0
        if args.indicators:
            _emit_json(
                client.ato_get_profile_indicators(
                    args.kind, args.indicators, limit=args.limit
                )
            )
            return 0
        if args.rules:
            _emit_json(client.ato_get_profile_rules(args.kind, args.rules))
            return 0
        kind = args.profiles or "detection"
        _emit_json(client.ato_query_profiles(kind=kind))
        return 0

    if sub == "sandbox":
        if args.yara:
            _emit_json(client.sandbox_list_yara_rules())
            return 0
        if args.yara_rule:
            _emit_json(client.sandbox_get_yara_rule(args.yara_rule))
            return 0
        if args.list:
            _emit_json(client.sandbox_list_samples(subset=args.list, limit=args.limit))
            return 0
        if args.sample_id and args.screenshot:
            blob = client.sandbox_get_url_scan_screenshot(args.sample_id)
            if use_json:
                _emit_json({"sample_id": args.sample_id, "bytes": len(blob)})
            else:
                _write_binary_output(blob, args.output, default_label="sandbox screenshot")
            return 0
        if args.sample_id:
            if args.report == "summary":
                _emit_json(client.sandbox_get_summary(args.sample_id))
            elif args.report == "static":
                _emit_json(client.sandbox_get_static_report(args.sample_id))
            elif args.report == "dynamic":
                _emit_json(
                    client.sandbox_get_dynamic_report(args.sample_id, task_id=args.task_id)
                )
            elif args.report == "urlscan":
                _emit_json(client.sandbox_get_url_scan_report(args.sample_id))
            else:
                _emit_json(client.sandbox_get_overview(args.sample_id))
            return 0
        if args.query:
            _emit_json(client.sandbox_search(args.query, limit=args.limit))
            return 0
        print("[-] Specify a query, --list, --sample-id, or --yara for `research sandbox`.", file=sys.stderr)
        return 1

    if sub == "asi":
        if args.asset:
            _emit_json(client.asi_read_asset(args.asset[0], args.asset[1]))
            return 0
        if args.asset_exposures:
            _emit_json(
                client.asi_list_asset_exposures(
                    args.asset_exposures[0], args.asset_exposures[1]
                )
            )
            return 0
        if args.assets:
            _emit_json(
                client.asi_find_assets(
                    args.assets,
                    asset_type=args.asset_type,
                    apex=args.apex,
                    exposure_severity=args.severity,
                    limit=args.limit,
                )
            )
            return 0
        if args.exposures:
            _emit_json(
                client.asi_list_exposures(
                    args.exposures,
                    filter_cve_id=args.cve,
                    filter_severity=args.severity,
                    limit=args.limit,
                )
            )
            return 0
        if args.signatures:
            _emit_json(
                client.asi_list_signatures(
                    args.signatures,
                    filter_cve_id=args.cve,
                    filter_severity_exact=args.severity,
                    limit=args.limit,
                )
            )
            return 0
        _emit_json(client.asi_list_projects())
        return 0

    if sub == "pfi":
        if args.status:
            _emit_json(client.pfi_get_task_status(args.status))
            return 0
        if args.preview:
            _emit_json(
                client.pfi_query_pipeline(
                    args.preview,
                    query=args.query,
                    from_date=args.from_date,
                    to_date=args.to_date,
                    dry_run=True,
                )
            )
            return 0
        if args.pickup:
            cols = _split_csv_arg(args.columns) or None
            out = client.pfi_pickup_data(args.pickup, fmt=args.format, columns=cols)
            if isinstance(out, str):
                print(out)
            else:
                _emit_json(out)
            return 0
        _emit_json(client.pfi_list_tasks())
        return 0

    if sub == "riskrecon":
        if args.domain:
            _emit_json(client.riskrecon_lookup_by_domain(args.domain))
            return 0
        if args.cve:
            _emit_json(client.riskrecon_lookup_by_cve(args.cve))
            return 0
        if args.ratings:
            _emit_json(client.riskrecon_get_ratings(args.ratings))
            return 0
        if args.findings:
            _emit_json(client.riskrecon_get_findings(args.findings, severity=args.severity))
            return 0
        if args.hosts:
            _emit_json(client.riskrecon_get_hosts(args.hosts))
            return 0
        if args.breaches:
            _emit_json(client.riskrecon_get_breach_events())
            return 0
        _emit_json(client.riskrecon_list_toes())
        return 0

    print(f"[-] Unknown research subcommand: {sub}", file=sys.stderr)
    return 1


def _build_sigma_config_from_args(args: argparse.Namespace) -> SigmaConversionConfig:
    """Layer CLI arguments onto a loaded ``SigmaConversionConfig`` profile."""
    sigma_config_path = getattr(args, "sigma_config", None)
    cfg = load_sigma_config(sigma_config_path)

    if getattr(args, "index_override", None) is not None:
        cfg.index_override = str(args.index_override).strip() or None
    if getattr(args, "index_map", None):
        cfg.index_map.update(parse_key_value_mapping(args.index_map, lowercase_keys=True))
    if getattr(args, "default_index", None) is not None:
        cfg.default_index = str(args.default_index).strip() or None

    if getattr(args, "table_fields", None) is not None:
        cfg.table_fields = str(args.table_fields).strip()
    if getattr(args, "custom_table_fields", None) is not None:
        extra = parse_field_list(args.custom_table_fields)
        for fld in extra:
            if fld not in cfg.custom_table_fields:
                cfg.custom_table_fields.append(fld)
    if getattr(args, "table_fields_map", None):
        cfg.table_fields_map.update(
            parse_key_value_mapping(args.table_fields_map, lowercase_keys=True)
        )

    if getattr(args, "suppress_fields", None) is not None:
        cfg.suppress_fields = str(args.suppress_fields).strip()
    if getattr(args, "custom_suppress_fields", None) is not None:
        extra_sup = parse_field_list(args.custom_suppress_fields)
        for fld in extra_sup:
            if fld not in cfg.custom_suppress_fields:
                cfg.custom_suppress_fields.append(fld)
    if getattr(args, "suppress_fields_map", None):
        cfg.suppress_fields_map.update(
            parse_key_value_mapping(args.suppress_fields_map, lowercase_keys=True)
        )

    if getattr(args, "field_map", None):
        cfg.field_map.update(parse_key_value_mapping(args.field_map, lowercase_keys=False))
    if getattr(args, "sourcetype_map", None):
        cfg.sourcetype_map.update(
            parse_key_value_mapping(args.sourcetype_map, lowercase_keys=True)
        )

    pipeline_arg = getattr(args, "pipeline", None)
    output_format_arg = getattr(args, "output_format", None)
    if pipeline_arg is not None:
        cfg.pipeline = pipeline_arg
        if output_format_arg is None:
            cfg.output_format = "data_model" if pipeline_arg == "splunk_cim" else "default"
    if getattr(args, "pipeline_file", None) is not None:
        cfg.pipeline_path = str(args.pipeline_file).strip() or None
    if output_format_arg is not None:
        cfg.output_format = output_format_arg

    if getattr(args, "no_split", False):
        cfg.split_by_index = False
    if getattr(args, "no_rule_fields", False):
        cfg.include_rule_fields = False

    has_profile = sigma_config_path is not None
    if not has_profile or args.mode != "overwrite":
        cfg.write_mode = args.mode
    if not has_profile or args.cron_schedule != "0 * * * *":
        cfg.cron_schedule = args.cron_schedule
    if not has_profile or args.earliest_time != "-70m":
        cfg.earliest_time = args.earliest_time
    if not has_profile or args.latest_time != "-10m":
        cfg.latest_time = args.latest_time
    if not has_profile or args.suppress_period != "86400s":
        cfg.suppress_period = args.suppress_period

    return cfg


def _handle_sigma(args: argparse.Namespace, client: Any, *, use_json: bool) -> int:
    workspace_dir = get_workspace_dir()
    cfg = _build_sigma_config_from_args(args)

    convert_files = getattr(args, "convert_file", None) or []
    if convert_files:
        local_rules: list[dict[str, Any]] = []
        for raw_path in convert_files:
            file_path = Path(raw_path).expanduser()
            if not file_path.is_file():
                raise FileNotFoundError(f"Sigma rule file not found: {file_path}")
            local_rules.append(
                {
                    "rule_id": file_path.stem,
                    "file_name": file_path.name,
                    "content": file_path.read_text(encoding="utf-8"),
                }
            )

        if args.export:
            summary = _run_quiet_if_json(
                use_json,
                export_rules_to_splunk,
                local_rules,
                output_path=args.output,
                config=cfg,
            )
            if use_json:
                _emit_json(
                    {
                        "status": "ok",
                        "rules_processed": len(local_rules),
                        "output": str(args.output),
                        "mode": cfg.write_mode,
                        "pipeline": cfg.pipeline,
                        "output_format": cfg.output_format,
                        **(summary if isinstance(summary, dict) else {}),
                    }
                )
            return 0

        converted_items = [convert_sigma_rule(item, config=cfg) for item in local_rules]
        if use_json:
            _emit_json(converted_items[0] if len(converted_items) == 1 else converted_items)
            return 0

        for item in converted_items:
            print("\n".join(item["stanzas"]))
        return 0

    import soclens.cli as _c

    rules = _run_quiet_if_json(
        use_json,
        _c.load_rules,
        client,
        refresh=args.refresh,
        days=args.days,
        cache_dir=workspace_dir,
    )

    if args.export:
        target_rules = search_rules(rules, args.query) if args.query else rules
        summary = _run_quiet_if_json(
            use_json,
            export_rules_to_splunk,
            target_rules,
            output_path=args.output,
            config=cfg,
        )
        if use_json:
            _emit_json(
                {
                    "status": "ok",
                    "rules_processed": len(target_rules),
                    "output": str(args.output),
                    "mode": cfg.write_mode,
                    "pipeline": cfg.pipeline,
                    "output_format": cfg.output_format,
                    **(summary if isinstance(summary, dict) else {}),
                }
            )
        return 0

    if args.query:
        matches = search_rules(rules, args.query)
        if use_json:
            _emit_json(matches)
            return 0
        if not matches:
            print(f"No rules found matching '{args.query}'.")
            return 0
        if len(matches) == 1:
            print_rule(matches[0])
            return 0
        print(f"Found {len(matches)} matching rules:")
        for idx, rule in enumerate(matches[:15]):
            print(f"  {idx + 1:2d}. {rule.get('title')} ({rule.get('file_name')})")
        if len(matches) > 15:
            print(f"  ... and {len(matches) - 15} more matches.")
        if not _stdin_is_tty():
            return 0
        while True:
            choice = input(f"\nSelect a number to view (1-{min(len(matches), 15)}), or press Enter to exit: ").strip()
            if not choice:
                break
            try:
                num = int(choice)
                if 1 <= num <= min(len(matches), 15):
                    print_rule(matches[num - 1])
                    break
            except ValueError:
                pass
        return 0

    if use_json:
        _emit_json(rules)
        return 0
    if not _stdin_is_tty():
        print(f"Loaded {len(rules)} Sigma rules.")
        return 0
    interactive_loop(rules, client, cache_dir=workspace_dir)
    return 0

